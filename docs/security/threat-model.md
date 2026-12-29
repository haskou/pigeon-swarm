<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# Threat model

This page lists who can attack Pigeon Swarm, what each attacker can and cannot do, and where the protection stops.
It restates decisions that are made elsewhere; it makes none. Every claim links the section that decides it. If this
page and a linked section disagree, the linked section wins.

A milestone, written M1, M2 and so on, is a stage of the build plan, and its Gate is the review that ends it: "before
Gate M5" means that Gate M5 is not passed until that work is done. Some stages have a short name in place of a number
(PV, MPLAT, MMAC).

Links: the decision records (ADRs) in [`docs/adr/`](../adr/) are the highest authority.

## 1. What is protected

- Message content is end-to-end encrypted, and no node receives anything it could decrypt ([ADR 0001 §2.7.2, invariant 5](../adr/0001-seed-and-identity-derivation.md#272-invariants-on-secrets-items-1-to-5)).
- End-to-end encryption (E2EE) from day one. One exception: public communities (a later phase) are not end-to-end encrypted, are opt-in per community and never apply to conversations. Public communities are not built.
- Private keys and the seed never exist in clear outside the device's memory. On disk they are only inside SQLCipher ([ADR 0001 §2.7.2, invariant 2](../adr/0001-seed-and-identity-derivation.md#272-invariants-on-secrets-items-1-to-5)).
- The root key is wrapped under the password and, at tier T0 (a Mac with a security chip), two results that only the chip gives, or, at tier T1, a random value that the OS credential store keeps, or under the password alone at tier T2; the root key in turn wraps the key of the SQLCipher database ([ADR 0002 §2.1.1](../adr/0002-password-kdf.md#211-local-key-protection-the-scheme-and-its-rules); [ADR 0002 §2.6.1](../adr/0002-password-kdf.md#261-combining-password-and-factor-hkdf-labels); [how it works §3.5](../architecture/how-it-works.md#35-the-password-and-the-root-key)). Tier T0 is built on macOS with a password ([ADR 0008 §2.2](../adr/0008-keystore-second-factor.md#22-macos-secure-enclave-factor-proven)); T0 on Windows and Linux is designed and not built yet ([ADR 0008 §2.4](../adr/0008-keystore-second-factor.md#24-windows-and-linux-designs-each-is-validated-on-its-own)).
- Without devices and without the seed, the account is unrecoverable. This is by design ([ADR 0001 §2.5.2](../adr/0001-seed-and-identity-derivation.md#252-recovery)).
- A device lost under tier T1 recovers the identity through the seed, and the local data of that device is lost: its history copy, its drafts and the contents of its OS credential store (the ADR 0008 keystore), including the T1 factor value ([ADR 0001 §2.5.2](../adr/0001-seed-and-identity-derivation.md#252-recovery)).

## 2. Attacker classes

### 2.1 Network and node attackers

The claim table below says what each actor can learn and what it cannot.

| Actor | Can learn | Cannot learn |
|---|---|---|
| Gateway node | Your IP, which mailboxes you request, when, padded sizes. For a mailbox whose registration it holds: its mailbox key and write key, random and in no record, so **not** the device or the account behind it (ADR 0021). It can still tie a mailbox to your account by the IP and timing of your account-named requests from the same address (not protected in v1, below); the client never sends own-mailbox requests and account-named requests on one connection ([ADR 0021 §2.13.1](../adr/0021-mailbox-write-permission.md#2131-connections-the-two-connection-rule-values-and-rules)). For every blob: the sender's account and device id, from the envelope header in clear, until the sealed sender is built (design in milestone M2.4, built in milestone M2.8, before Gate M2). When a copy the client sent is past the wait for its acknowledgement: one more read of the mailbox at each resend, a read like any other | Content, keys, password; the device or account behind a mailbox from any key or record |
| Node of a linking code | That an account adds a device, and when; which account, because the provisioning names it in its clear header like any blob, until the sealed sender is built (milestone M2.8, before Gate M2); the addresses of both devices (not protected in v1) | The seed, the grants or their number |
| Contact who sends a text, and the node of that contact's mailbox | The contact: that the receiving device stored the text: its history row committed in the transaction that recorded its id, or it was stored with its message request and moved to the history when the user accepted (the delivery acknowledgement, sent inside the session as an acknowledgement-only message, [ADR 0021 §2.6.2](../adr/0021-mailbox-write-permission.md#262-durable-outbox-sender-side)), and roughly when, because the first try waits only the jittered first delay of the outbox (30 s by default, drawn by `UniformUse::OutboxRetryJitter`), or no wait when the reader sends that device anything sooner (a reply or a grant goes behind the held acknowledgement, so it shows only that the text was stored before that send; a text the history refused is handed out once, marked as not saved, and acknowledged by nobody, so it may be shown twice while the history stays full); a node or an observer that sees the reader's `Put` close in time to its mailbox read can link the two, until the relay hops of milestone M2.8 (not protected in v1). A new session that the contact starts also brings the texts that this device sent to that contact device and that wait for their acknowledgement, once each, sealed again before their wait has passed; the random delay holds them only when an acknowledgement was queued before them, so after a new session with no text, or with an acknowledgement that is still owed, they leave at the next resend and show when this device was online. The node: a blob of the size class of every message, from the reader's address | Whether the row still exists. A text handed out with no sender, a text the history refused and a text over the bound of its request are acknowledged by nobody; each blob of them is shown at most once, so a text may show twice (first copy and one new seal). Whether the text was read by the user (the place up to which the user read a conversation is kept on the device and no message carries it, [ADR 0028 §2.10](../adr/0028-where-rules-and-ports-live.md#210-the-local-chat-history)), its content or its id (the id and the acknowledgement travel inside the session encryption). A sender who is not an accepted correspondent (a message request) learns nothing: no acknowledgement is sent before the user accepts the request, because one would tell an unknown sender that the address is live and when it was online; nothing is sent for a request that is declined, never answered or blocked either. The text of a request is stored with it, and only a stored text is acknowledged: one that did not fit the bound of its request, or that came from a device the account has removed by the time of the acceptance, never is. At the acceptance, once the sender's grant arrived, the acknowledgement of each request copy reveals which of the request's copies each receiving device opened, not when (the first try waits the jittered first delay); an acceptance made on another device of the account settles nothing on this device until the sync of accepted correspondents between the devices (milestone M2.10), so the sender may show the request as failed (`Unanswered`) though it was read |
| Recipient of a text (the sender's clock) | The clock of the sending device in milliseconds when the user sent it, which every copy of a text carries inside the session encryption ([ADR 0021 §2.6.2](../adr/0021-mailbox-write-permission.md#262-durable-outbox-sender-side), "Seen message ids (receiver)"), and, by comparing it with its own clock, how long a copy waited on the way; it keeps it only in its seen message ids, for the eviction watermark. A node learns nothing of it (the time is inside the encryption) | Anything else of the sender's device; the time is never shown, not written to the history and not sent back in an acknowledgement |
| Malicious node: releases a withheld or re-sealed copy after its id left the receiver's seen-id set (90 days, or a cap) | Nothing new for a node; the text would show once more, an authentic text of its authentic sender | A second display: the copy carries the sender time of the message, and a sender time at or below the eviction watermark of its sender or the floor of the set is refused, not shown, confirmed as a permanent refusal and never acknowledged; a never-shown late copy is refused the same way and ends as `Failed(Unacknowledged)` at its sender, who sees it. **Closed** ([ADR 0021 §2.6.2](../adr/0021-mailbox-write-permission.md#262-durable-outbox-sender-side), "Seen message ids (receiver)"; pinned by `a_copy_re_delivered_after_the_cap_gave_its_entry_up_is_refused` and `a_copy_re_delivered_after_the_ninety_day_expiry_is_refused_and_a_newer_one_is_shown`, `crates/sdk/src/profile/sessions/first_message/tests/sessions/watermark.rs`). **Residual:** the rollback of the whole profile to an older file loses the marks with the rest ([ADR 0002](../adr/0002-password-kdf.md) R7, accepted) |
| Malicious node, or a sender who keeps the queue full: a device keeps its old prekeys longer | Nothing alone. With the unlocked profile of the device, or its files and the password: the texts of recorded first messages that used an old signed and Kyber pair and no one-time prekey, up to the first reply of each conversation, for about 30 days longer for each wipe than with queues that are read to the end. A node can bring such messages about, because it may withhold one-time prekeys | Hold a wipe back without end: from 60 days after its stamp a retired key goes at the first attempt that comes a day or more after the one that found it late, also when the node refuses, does not answer or cannot be reached, when a next message always waits, and on a removed device ([ADR 0014 §2.6.1](../adr/0014-identity-record-transport.md#261-values-and-rules)). Make the device wipe a key early by refusing a read or by filling the queue. **Residual (accepted):** after those 60 days a session start that still waits in a delivery mailbox can be refused, and the app of its sender shows it as failed; a message left at a node that the device no longer uses is refused if the device goes back there after the wipe; a pair whose new bundle no node has confirmed has no stamp yet, and none of this counts for it until it has one (next row) |
| Malicious node: refuses the directory connection after the device rotated its prekeys, or never answers the reads that come before the prekey step | Nothing alone. It goes on serving the old bundle, and with the unlocked profile of the device, or its files and the password, the texts of recorded first messages that used that bundle and no one-time prekey can be read, up to the first reply of each conversation, for as long as it does so | Keep the old pair once the device can hand over its new bundle: the device tries at every open and once every 24 hours while it is open, also when no round of its reads ends for an hour, and the wipe rules count from the confirmation, or from the 30-day silent bound, also when the node takes the bundle and never answers ([ADR 0014 §2.6.1](../adr/0014-identity-record-transport.md#261-values-and-rules)). Learn more from the daily step than from an open: it is the same requests on the same connection. **Residual (accepted):** there is no time limit while the node refuses, because a wipe would refuse the honest first messages that are still sealed from the bundle it serves. The reads of the device fail too when the node does not answer them, and the app shows that. An open of less than an hour whose reads never come to an end does not make the step. Once another node of the account holds its records and confirms the new bundle, the wipe rules count from that confirmation. A dial that gets no answer counts as a request that was sent, so 30 days after the rotation it stamps the pair, and first messages sealed from the old bundle can be refused from 30 days after that stamp. On a device that was removed the pair is stamped at the first look after the removal, so there the time limit holds. |
| Contact, or its stolen device, that sets a future or past sender time; senders from more than 65 536 accounts | The contact: that its next texts at this receiver are refused for as long as the mark stands, visible at the sender | A sender time above the clock of the receiver plus one hour is refused before any store read, so no mark rises beyond the largest first-seen time of an entry plus one hour: only the contact's own later texts, at most an hour newer than its evicted ones, can be refused, never another account's; a past time refuses only the texts of its own account once a mark is set. **Bound:** the receiver holds at most 65 536 watermarks, so a flood of message requests from more than 65 536 distinct accounts that each lose an entry to a cap within 90 days fills them, and each fold then raises the floor to the 4 096th smallest watermark, at most the clock plus one hour: this receiver then refuses every sender's texts up to that value and every delayed copy older than it, visible at the senders as unacknowledged, and shows nothing twice; pinned by `the_insert_of_watermark_number_65537_folds_the_4096_smallest_into_the_floor` (`crates/store/src/seen_messages/watermark/tests.rs`). Pinned by `a_sender_time_of_now_plus_one_hour_is_admitted_and_one_millisecond_more_is_ahead` (`crates/core/src/seen_messages/watermark/tests.rs`) and `a_future_dated_copy_leaves_no_mark_and_the_floor_never_passes_now_plus_one_hour` (`crates/sdk/src/profile/sessions/first_message/tests/sessions/watermark.rs`) |
| Whoever holds the broken classical identity key of an account that wrote a message request, or of one the user is about to add, once this profile marked the account changed | Nothing by the acceptance: it is refused before anything is sealed ([ADR 0025 §10, "Verification"](../adr/0025-device-linking-bundle.md#10-devices-the-user-steps)) | The user's write grant, a text or an acknowledgement: the account does not become an accepted correspondent, by an answer, a first send or an add, before the user compared its safety number and reconfirmed it. The warning alone is left only for an unverified contact that was accepted before the mark. **Limit:** a holder of that key can cause the mark with one conflict document, and then the acceptance waits for the reconfirmation (section 2.12, "False identity conflict") |
| Stranger who sends first messages, and a node that replays them, against a profile whose user deletes message requests | The stranger and the node: nothing from a delete, which makes no network request and is not synchronised to the linked devices of the account (each device keeps its own requests, a stated limit). After the user adds the person again, the sender learns, by the one acknowledgement of the new seal of a deleted text, that this device had received that text: one acknowledgement per deleted text, only for a sender the user then accepted | A replay of a first message whose text was shown builds no request again and stores nothing: the whole commit of the step rolls back on the seen message id, so a stranger or a node cannot refill a request the user deleted, or one that the cap evicted, with a text this device showed. A first message that carries no text (a grant-only message) is refused for an account with no request and no correspondent record, and nothing of it is stored: it makes no empty request and evicts no other one. Limits: a text refused for a sender time ahead of the clock from an account with no request is not spent, so a node that kept it can deliver it later and it shows once; a refused copy on a one-time prekey costs one open and one inbox rebuild at each delivery, bounded by the intro queue and read-window limits; a text this device never showed can build the request again; a later message of the session that the delete removed is refused with nothing stored; the device of the sender seals the text again on a new session after the re-seal wait, and that copy makes a new request. It does this for every text that nothing acknowledged, so it says nothing about a delete. A delete removes everything kept for the request through the one removal body of the eviction and the delete of a contact, in one transaction, and settles the acknowledgements owed to the account, so a deleted text is never acknowledged by the later acceptance ([ADR 0021 §2.7](../adr/0021-mailbox-write-permission.md#27-a-strangers-first-message-the-intro-queue), [ADR 0011 §2.6.7](../adr/0011-identity-signing-domains.md#267-module-notes-the-stored-forms-and-rules-of-the-identity-records-sessions-and-first-messages-cratesstore-cratescore)). Pinned by `a_replay_of_the_deleted_text_builds_no_request_stores_nothing_and_acknowledges_nothing`, `a_later_text_on_the_last_resort_session_of_a_deleted_request_starts_a_new_request`, `a_later_text_on_a_one_time_prekey_session_of_a_deleted_request_does_not_open_and_stores_nothing`, `a_first_message_with_no_text_builds_no_request_and_stores_nothing` and `a_message_with_no_text_evicts_no_request_at_the_cap` (`crates/sdk/src/profile/sessions/first_message/tests/sessions/`) |
| Contact the user deleted | Before the user accepts or adds the person again: nothing from the delete; acknowledgements stop, as for a device that is off. After it: an acknowledgement of each text that arrives, and from the pattern of acknowledgements and the new session that this device had removed the old one | A text on the removed session does not open; it comes back after the re-seal wait, or sooner when this device starts a new session with that contact (the user added the person again and wrote) or when another text on the removed session stayed silent first, as a new request, or as a message if the person was added again. The contact keeps its write grant until the write key changes (planned for milestone M2.7). |
| Stranger who sends first messages, and the node of the intro queue, against a profile that refuses strangers (a setting, off by default) | The stranger: nothing from the state of its message, the same for a refused, a deleted and an unread one. One that empties the prekey pool of the device can see from the bundles it fetches whether keys come back, that is whether messages are being opened; it cannot tell a refused one from an unread one. The node: that this device refused one message of the account the clear header names, from the time of the confirm and from the one-time prekey that is not refilled; no content | The first message of an account this device holds no record of is dropped before any decryption, spends no one-time prekey, leaves no row and is confirmed in the round that read it, so 64 of them do not hold back the next message. The transaction that would store the request reads the setting again, and a damaged setting counts as on. Limits: the setting is of this device only (a linked device starts with it off, and a person accepted on another device is a stranger here); a node still stores the messages, and a sender with many source prefixes can still use up the hourly tickets of the device; open requests stay; a copy that a node kept may become a request once the setting is off; a profile restored from an older file has the setting of that file; the block of one person is a separate action, not built yet. Closed in milestone M2.8: the sealed sender hides who wrote, and the confirm time and the prekey refill become the same for a refused and an opened message ([ADR 0021 §2.7.1](../adr/0021-mailbox-write-permission.md#271-a-strangers-first-message-the-intro-queue-values-and-rules) and section 4 there). Pinned by `a_stranger_is_refused_with_no_row_and_no_prekey_and_its_message_opens_once_the_setting_is_off` (`crates/sdk/src/profile/sessions/first_message/tests/sessions/message_requests/strangers.rs`), `a_full_page_of_refused_messages_is_confirmed_in_its_round_and_the_next_message_opens` (`crates/sdk/src/messenger/receiver/tests/intro_answer/strangers.rs`) and `the_sender_sees_the_same_state_for_a_refused_a_deleted_and_an_unread_message` (`crates/libp2p-client/tests/it/handle/strangers.rs`) |
| Node that holds a newly linked device's intro queue | When the account holds more grants than the provisioning carries: that the account's existing device writes into that queue, which is named by the account by design, right after it lists a new device, and from the number and size of those messages a coarse count of the grants beyond the provisioning ([ADR 0025 §9.11](../adr/0025-device-linking-bundle.md#911-the-grants-that-did-not-fit-the-overflow-batches)); not protected in v1 | The grants, their senders or any mailbox of the new device (the grants never go through a mailbox, so no mailbox is tied to the account) |
| Swarm node | That a mailbox exists and its padded volume; its two random public keys, with which it verifies reads and writes ([ADR 0021 §2.0](../adr/0021-mailbox-write-permission.md#20-the-node-and-its-mailboxes-the-head-rules)); for every stored blob, the sender's account and device id (envelope header), until the sealed sender is built (milestone M2.8, before Gate M2) | Content; the recipient device or account from any key or record (ADR 0021) |
| Swarm node storing encrypted history (not built yet; [ADR 0019 §2.10](../adr/0019-encrypted-history-format.md#210-who-can-decrypt-and-what-a-swarm-node-sees)) | That an object exists, its padded size (the plaintext is padded before sealing), that is, which of five sizes an object has (4, 16, 64 or 256 KiB, or 1 MiB, [ADR 0019 §2.11](../adr/0019-encrypted-history-format.md#211-padding-a-rule-of-the-format-and-its-scheme)) and, for a payload above 1 MiB, into how many objects it was split, never the exact payload length (the number, sizes and times of an account's objects still show how much history it writes), its version bytes, its storage key, when and from where it is read and written, and what the access rule shows ([ADR 0035 §2.7.8](../adr/0035-history-synchronisation.md#278-what-the-authorisation-shows-a-node), Accepted): the account and the device (its id and keys) of every request, so all requests of one device link across connections and addresses; the link between all objects of one account, since each stored object's proof names the account and the device that wrote it; and the time and kind of every request. Every list, read, write and delete is authenticated by a device key that the account's `DeviceList` lists as active (section 2.6, "History after a revoke") | The content and its kind, any key, the seed |
| Node serving or forwarding a record or bundle fetch ([ADR 0014 §2.11](../adr/0014-identity-record-transport.md#211-what-a-node-learns-from-fetches-privacy)) | The raw `account_id` (and device id) asked for, the time and the requester's IP, so who looks up whom; a bundle fetch also says that this address is about to open a session with that device. It also sees, for a publisher, its IP and when it published | Who the requester is as an account (a fetch carries no identity, key or signature), whether the pool of one-time prekeys is empty or the limit was hit (the answer is the same), any key it can use |
| The own node of a desktop client after an unlock ([desktop client, rule 35a](desktop-client.md#211-revocation-timing)) | Which contacts still have an unfinished message or acknowledgement. The client tries them again by itself, and a try asks this node for the public records of the contact when neither a contact card nor the nodes kept with the contact name another node. A node of the card, or one kept with the contact, learns the same about that one contact. It learns the same set again at every unlock until each copy went out or ended. The client tries one contact every 10 seconds, in the order of the account bytes, and waits up to 16 minutes before it tries the same one again: this bounds the pace and keeps names, last messages and preferences out of the order. It does not hide the set. When the copies go out through this node, it also sees each of them, so how many there were | The text; how many messages wait for a contact whose copies go through another node; and, from the order of the tries, which contact matters most or was written to last. Open until milestone M2.8, before Gate M2: the client then sends these requests through a relay hop, so the node no longer ties them to the address of the user |
| The own node of a desktop client while the person uses it ([desktop client, rule 35b](desktop-client.md#211-revocation-timing)) | That the client is online, and its reads of the mailbox and of the introduction queue. The reads follow a clock of two seconds and the notices of new messages, not the steps of the person. Seven things can still show that the client did something, and not what: a message that lands shortly after a step is read at the next tick of that clock and not at once; a step that comes while a request is on its way can end that request; a step that takes long holds the next read back; while the notify stream is down, the reads that are due every second are left out until the next tick; a request that the client makes by itself and that waits for the end of a read (a new write key, the renewal of the username, another try to confirm the devices of a contact) goes out sooner when a step ends that read, and can then show the moment of the step: up to two seconds sooner when the read is the wait for a new message, and up to about two minutes sooner when it is the read before a retry, which has no limit of its own and lasts that long at a node that gives no answer; after a step ended the read before a retry, nothing is sent again in that turn, and the retry comes in a later one; and when a step ended a read that was asked for more than two seconds before, the time of the next read tells in which window of two seconds the step came. The client also does such a step by itself after a message came, to show it, so none of these alone says that the person is there. A step that asks this node for something, such as a search or a message sent through it, shows as that request | Which step it was; that a chat was opened, or which one; whether a text was read |
| Node that serves a client connection, any protocol ([ADR 0018](../adr/0018-client-peer-id.md#7-where-the-rules-are-repeated)) | The IP, the time, and a `PeerId` that exists for that connection only. Everything on one connection is linked by the connection (mailbox reads, signal listens and directory fetches to that node). With the IP unchanged, successive connections are linked by IP and timing | A `PeerId` that follows the device across an IP change, across nodes or across networks; the account behind a `PeerId` |
| **Private networks on one node (client side)** ([ADR 0038](../adr/0038-client-access-to-the-networks-of-a-node.md)) | A node shows its clients one endpoint for all its networks: one address and one `PeerId`. The per-network `PeerId`s hide the node from outsiders, not from members: every member of a private network who knows the client endpoint of a node knows the same endpoint in the public network, and members of two networks can tell that one node serves both. The network paths also show it: same address, same times. An outsider who knows the id of a network (it is in the clear in the `IdentityDoc` of its members) and asks a node for it gets the same answer, no earlier than the same moment, whether the node serves it or not. Somebody who holds no key and no token of the network is refused from the memory of the node, so the writes of its members do not delay the refusal. A client reaches the directory and the intro queues of a private network only with a proof of an account that the owner added, made by an active device key of it ([ADR 0039](../adr/0039-account-proof-on-a-private-connection.md)). Everybody else is refused from memory, also under the account id of a real member. In a private network the node of a class N connection learns the account and the device that ask, with each record, username and contact they look up. This includes the nodes that a contact card names: a node need not belong to the network to be asked for it, so whoever runs one learns who adds the card. A member with many devices can use up the places for devices over 8 of each account; he cannot take the place of an account, keep out one of the 8 lowest device ids of anybody, or stop a revocation. When the owner removes an account, its mailboxes stay, because a mailbox names no account: who holds the key of one goes on using it, and no command removes it. After the removal the node has forgotten the revocations of the account, so an old file of it brings a revoked device back, and so does an old list in the file of a first `add`: the list has a real signature, and the file does not say whether it is the newest. The owner can see it, because `join-network` and `network-member add` both print the version of the list and the number of active devices. It lasts until an active device of the account that uses the network checks its own list there, at the first open and then every 15 to 45 minutes: that check sends the newer list and names the network until the node took it. From then on the node refuses the revoked device, at its next request also on a connection that is open. The first messages that wait for a device that the owner revoked or removed go when the running node looks for the change; after a change that it could not follow, because it was stopped or did not have the device in memory, they stay until they expire, 30 days at most, and no revoked or removed device can read them. A device that was revoked stays a member at a node that no revoking list reached. Two devices of an account that join a network each over different public nodes can sign two documents for one version; each lists only its own network until one device sees both (*closes it:* milestone M2.6b, which reads own records from several nodes). The nodes of the other private networks of an account keep its older document until their owners add a new file; a contact that holds the newer one goes on with that (*closes it:* milestone M2.9, in which a device publishes the newer records that a node lacks). A stolen device key reads the directory of the network and the encrypted intro queue until such a list arrives. A busy node answers late for every id alike, in steps of 50 ms. What anybody can still see is how busy the node is: a write in the public network waits for the same disk. The host sees everything; a copy of the data directory names each network by the SHA-256 of its id, which anyone who has the id can compute. A network with no running private instance is not served to clients either. Between nodes, `identify` in a private network tells a peer no address that the host listens on. The public instance tells every peer all of them, those of the home network, a VPN and containers included, so two nodes that tell the same inner addresses can be seen to run on one host (*closes it:* the discovery work, milestone M2.4, which decides the addresses that a node tells) | From the bytes of the answers: whether the node serves a network that the asker is not in. From any answer: a record, mailbox or username of that network |
| Node that holds a client's notify stream ([ADR 0036](../adr/0036-mailbox-new-message-notice.md)) | The same facts a poll shows it: the IP, the connection, the mailbox id (class U) or the intro queue key and the account (class N), the proof of the key, that the client is online, and the moment each blob lands. Beyond the poll: the moment of each notice and the alive byte that answers it, and for the intro stream that the class N connection names the account for as long as the stream lives. The receiver reads both sources in the round that a notice starts, so the own mailbox node and any sender of an intro to the account (the intro-queue node is not needed) see, within a round trip, that the mailbox and the account are one reader (a poll showed it within the interval). A network observer sees one small frame at the moment a blob lands and one every 30 s, so the arrival time is exact where a poll showed it to within the interval; one vantage learns only a sharper time of a fact it had, and a match of a sender and a reader needs both ends: the global-observer exclusion of "Not protected in v1", below, which this does not narrow | Which blob, how many or from whom (the notice is one byte). A prober that opens a notify stream cannot learn whether this node holds a mailbox id, or that its owner is online: an unknown, a removed and a badly signed subscribe are verified against a stand-in key, cost the same work and get the same answer, and the answer to a writer does not depend on a stream; the content |
| Whoever controls the name lookup of the client at the moment it first connects to a node typed as a name and a port (a café or hotel network, a hijacked domain or name server) | That the client reached for that name, and, by answering the first connection with its own node, the client's IP address, when it is online, and the messages it sends and fetches through it (all end-to-end encrypted, but delayed or dropped at will); if the account is created through that node, the node addresses of the contact card, which then point contacts at it | Anything after the first connection: the client keeps the node id that the first authenticated handshake proved and refuses a different one ("a different node answered") until the person accepts it, so a lookup changed later gets no connection. The first connection can be told apart only by a person who compares the short form of the id that the screen shows with the one the node's owner gave (residual below). A name written by someone else that resolves to loopback, or to a private address unless the setting admits the private ranges, is refused before any socket opens (paragraph below) |
| Bridge node | Your public identity records in both networks | Nothing private |
| Node host | The accounts that claim and reclaim the node, the old one and the new one (not built yet) | — |
| Members and administrators of two networks | The owner account that each admission records (not built yet), so every owner's member nodes in both networks; for an administrator also the node named by its attestation (not built yet; ADR 0023 R7) | — |
| Member node of a private network | Which witnesses are online and when, from their votes and head messages (not built yet; ADR 0024 R-W7) | Any key |
| Forwarder: the node that passes bulk data between two nodes that cannot reach each other (built, off unless the operator turns it on; a node that pulls an object asks one when it cannot reach a node of the order directly; [ADR 0040](../adr/0040-member-node-forwarding.md)) | By design, who talks to whom, as ids of nodes and not of accounts: the `PeerId` and the address of both nodes, which data-plane protocol they speak, and the time, size and direction of the traffic, so perhaps the size of the object. Its answers tell the node that asks something too: a success says that the target is online and linked to this forwarder, which a public target publishes itself in its circuit addresses; a refusal has one code for a target that is unknown, not connected, busy or unwilling, but the time of the answer can tell a target that refused from one that is not there. On a private network the target trusts the forwarder that the asking node holds the network key (*closes it:* the membership gate, milestone M3; before it nothing in the code refuses that, but nothing shipped makes the key file that a private instance needs, and the work that first gives an operator one comes after the gate or keeps forwarding refused there) | Read, change or invent a byte, take the place of either node, or see which object is asked for: the two nodes run TLS with each other through it. Choose its victims: a target takes paths only over connections that it opened itself. In the public network a node that can be reached directly has none for this and takes no path; in a private network every node that lists peers takes paths over its connections to them, reachable or not, at most 4 for each and 32 in all. Gain more than this row by blocking the direct way between two nodes. Join two networks. It can drop, delay and refuse; the data then comes from another node or the read ends in `ObjectUnavailable`, never through the circuit relay |
| Circuit relay: a node of the public network that passes signalling between two nodes that cannot reach each other yet (off by default) | By design, who wants to talk to whom, as ids of nodes and not of accounts: both `PeerId`s, both addresses, the time, and the number of bytes, at most 64 KiB for each circuit. It knows which nodes cannot be reached directly, and those nodes publish that themselves in their circuit addresses | Read or change a byte, or take the place of either node: both nodes run TLS 1.3 with X25519MLKEM768 with each other through it, and each proves its node key and its proof of work before anything else is said. Carry files, messages or directory requests: on such a connection a node offers and accepts only the proof exchange, `identify` and hole punching, and every other protocol is refused in both directions, so bulk data never goes through a relay; a circuit also ends at 64 KiB, less than one data block. Choose its nodes: a node asks for a place only at relays that it dialed itself, at most 3 by default, in different address groups. It can refuse, delay and drop |
| A node that asks for a direct connection through a relay | At most 4 public addresses of the node it asks, with the port its router uses (with `--allow-internal-addresses` also an internal one that others reported), and its listen addresses, as every node that connects learns them. Any node with a valid proof of work can ask; a node that must not tell its address runs with `--relays 0` and lists no peer behind a relay | Take over anything of the relayed connection: the direct one makes its own TLS handshake, its own node proof and its own class. Make the node connect into its own network, as far as the node knows that network: private addresses and ports below 1024 are refused (with `--allow-internal-addresses` only the internal addresses of the node itself are), and so is every address in the IPv4 /24 or IPv6 /48 of an address that the node listens on, that its operator named or that a node it dialed reported. Reports can be false, so a node takes an IPv6 address only when it listens on a public IPv6 address itself or its operator named one. One refused address refuses the whole request. Get around a connection limit: the node that was asked counts the connection as an incoming one |
| Reader of a node's capacity declaration: a member of a private network, any dialer of a public node; and a node asked by a holder probe (not built yet; [ADR 0033 §2.1 and §2.3](../adr/0033-swarm-placement-capacity-and-loss.md)) | The quota the node offers to the network, its fill level in four buckets (the warning thresholds reached, 0 to 3), its archive flag and when it signed the record; in the public network any dialer learns it, so which nodes are big (ADR 0033 R6). A node asked by `Have`: the key hash of the object asked for and that the asker looks for it, which is why the computed holders are asked first | The accounts, the content, which objects the node holds beyond the key asked for; a declaration cannot make a node weigh more than the cap of four times the median quota (ADR 0033 §2.4) |
| Member of a private network that holds or freezes every rendezvous slot of each epoch (ADR 0010 §2.3), or a network where no member gets a slot (not built yet; [ADR 0033 §2.3 and T13](../adr/0033-swarm-placement-capacity-and-loss.md)) | Nothing about the capacity of the others; it disables the rendezvous layer until it is expelled (ADR 0010) | Zero the placement weight of the other members: a member's capacity declaration also travels on a fetch over the membership-gated connection, from that member or from any member that holds it, and a reader keeps the newest valid record from any carrier; a relaying member cannot forge it or roll it back; it can give a reader with no entry an older live record, the stale record of ADR 0033 T8. **Bound:** a member that no reader reaches over the gate, directly or through a holder, for 24 h (`declaration_ttl`) weighs zero in that reader's view, which is the gone rule; at most two fetches per member per hour (the member, then one holder in turn), at most the member count times 132 bytes per asking member per hour at the answerer, no disk read |
| Node that is asked for an account and then not used | That this account was asked for, from this internet address and at this time: before the desktop client saves a node as the entry node of an account that is on another node already, it asks that node for the identity document of the account ([desktop client, rule 19](desktop-client.md#24-the-settings-file)). The app says so on the Nodes page and while it asks, and the check of a typed node alone names no account | From the ask alone: which node the account is on, the contacts, any text. The account number lets the node ask other nodes for the records of the account, which are public. The ask publishes nothing and goes over a connection of its own |
| Node of another network of the same person | What the device does in the network of that node. Somebody who runs a node in both networks can link the traffic to one contact device, because one session serves every network and its key is in the clear header of the blobs, until the sealed sender is built (design in milestone M2.4, built in milestone M2.8) | That a message was sent in another network, or waits there. Every copy, kept text, new seal and owed acknowledgement names the network of its send, and work in one network asks no node, tries no copy and seals nothing for another. A copy by intro goes to a node of the contact's card, and a card does not say to which network a node belongs, so the connection names the network of the send: a node that does not serve that network refuses the copy, and it goes to no other network. **Limits:** the node that the card names learns the id of the network it is asked for and, in a private one, the account that asks, whether it serves that network or not (the row "Private networks on one node (client side)"). Of a network that the device never uses again, a text that no node took ends at its age limit. A text that a node took, or that was sealed again, has no end without an empty read of the mailbox of that network: it reads as sent and keeps its place in the outbox, inside the caps of 4 096 copies for each account and 16 384 in all and the caps of the queue, until the user deletes the contact or the conversation, or ends the use of that network on this device ([ADR 0021 §2.6.2](../adr/0021-mailbox-write-permission.md#262-durable-outbox-sender-side), "The network of a copy"). After that end the device asks that network for no message. Its nodes still serve the entry of the account and the prekeys of the device, and they keep and fill its mailbox, which nobody reads; a contact sees its text as sent and later as not acknowledged. A revocation that has not reached the network stays recorded and shown, and is sent when a node of it is asked again. |
| Malicious node | Can refuse to serve or to store. Can say that it holds an account it does not serve: the records of an account are public, so it can copy them, and the ask of the desktop client before a node is saved catches an honest node only. The user then moves to it as to any node that loses messages, and sees no notice | Read or forge. Losses are detected with encrypted acknowledgements, and a text a node took and the receiver never stored is sealed again once after the wait (ADR 0021 §2.6.2, "Re-seal"); proven by `a_copy_a_node_took_and_the_receiver_lost_reaches_it_once_through_a_new_seal` (`crates/libp2p-client/tests/it/send/reseal.rs`, real nodes). A node that refuses or is down at the send no longer loses the text: it is kept as a pending row (no text outside the history row) and sealed once a node serves the keys, never for a device revoked or added since the send nor while the identity of the contact is marked changed, and it ends as `Failed(Expired)` at the age limit (7 days) when no node does (ADR 0021 §2.6.2, "Pending"); proven by `a_first_text_kept_while_no_node_of_the_card_answers_is_sealed_and_read_once_when_one_does` (`crates/libp2p-client/tests/it/send/pending.rs`, real node). The same holds for a text written before the own node was reached at all since the start: it is kept on what the profile last knew, nothing is sealed or signed then, and the list, the identity mark and the standing of the own device are read again before the seal. When the node is back it sees how many texts waited, not when they were written; proven by `a_text_kept_while_the_own_node_was_down_since_the_start_is_read_once_and_in_order` (`crates/libp2p-client/tests/it/handle/kept_offline.rs`, real node). A text that a front end has not handed to a send yet is in the profile too, from the press of Send on (ADR 0021 §2.6.2, "Unsent"): a node that stays silent, a close or a crash cannot make it vanish; it reads as not sent and only the user sends it. The node of the own mailbox can delay the report that a text was not acknowledged, by refusing reads or never letting the mailbox run empty; the text then reads as sent, never as delivered. The awaiting caps bound the copies kept that way, a full room refuses a new text and removes nothing, and such a copy does not hold the history retention once it can no longer be sealed again (ADR 0021 §2.6.2, "The inbox comes first"). A node that hides an acknowledgement makes a delivered text end as not acknowledged, and so does a move of the mailbox to another node, where nobody reads what was put at the old one. A contact that holds a grant can keep the mailbox from running empty too, by writing without a pause: that holds the due copies to every contact, not only its own, and with the awaiting room full (4 096 copies for each account, 16 384 in all) new texts are refused; deleting the contact or its conversation frees its copies. In a profile with mailboxes in several networks a copy needs the empty read of the mailbox of its own network and of no other one, so one mailbox out of reach holds the due copies of its network alone. A copy sealed again whose new seal no node took follows the same rule: the acknowledgement of its first copy ends it, and it is sent, and ends at its age limit, only after the empty read, so a node that never lets the mailbox run empty can hold it in the queued room, inside the queued caps. In none of these cases does a text read as delivered without its acknowledgement. **Closes them:** the read of the mailbox at a second node before a text ends that way (milestone M2.5b), the replication between the nodes of a swarm (milestone M2.5), and blocking a contact, which rotates the write key (milestone M2.7). **Pins:** the table in ADR 0021 §2.6.2, "What stays open", item 3. The custodian of the intro queue of an account is not held by its own intro limiter, so it can mint 64 fresh accounts and flush every unread message request of that account at no cost; the 13 source prefixes of the flood (row "A contact or stranger who fills the profile to slow the unlock", below) are the cost for an honest custodian only. Availability only: it can already withhold every request it holds, and the flood also pushes out the unread requests that reached the profile earlier, through it or through another custodian of the device. **Bound:** at most the 64 unread requests of the profile (`REQUEST_CAP`). **Closes it:** at the cap the profile evicts the oldest request of the custodian that delivered the most of the held requests, so one custodian's flood evicts only requests that came through it (ADR 0021 §2.7.1), in milestone M2.7, before Gate M2; what stays is inherent: a bounded store must evict or refuse at its cap, refusing would let 64 strangers block every later request, and a custodian can already withhold what it holds. A mailbox node that hides acknowledgements makes the sender start one new session state for each contact device and re-seal wait; if the directory node then serves no one-time prekey, the secrecy of the texts on that state rests on the static prekeys of the receiver until its first answer, as for any first message. |
| Network scanner (without key or certificate) | That the node listens and on how many ports; that it is a node of a Pigeon private network if the same port answers over TCP (24 bytes and silence) and over QUIC. In networks with QUIC turned on: the node's PeerId in each network, stable even if it changes IP, and that it is libp2p | Which network each port belongs to, its members, the content |
| Whoever controls an announced address of a member | In networks with QUIC turned on: the PeerId in that network of the node that connects to it | The same as the scanner |
| Global traffic observer | Timing patterns | Content |
| Anyone who can read the swarm of a network where the user **published** the handle | The `HandleEntry`: `name`, `AccountId`, identity key, and (through `IdentityDoc`) which networks list the identity. A handle is a stable pseudonym, so it links the identity across the networks where it is published, and to the real person if the user uses a real name | The real name, email or phone number (none is ever collected) |
| Anyone who can read the swarm of a network where the handle is **not** published (the default for a new network) | The `AccountId`, `IdentityDoc`, `DeviceList` and `Profile` as before; no username. A lookup or a search for the handle there finds nothing, but the lookup itself reaches them (see the lookup row below) | The username, even if it is public in another network (bridge nodes never copy `HandleEntry`, not built yet) |
| Anyone who can read the name key of a network | For each name, the list of accounts that chose "findable by name" for it in that network (`HandleEntry` of each: name, `AccountId`, identity key), i.e. a directory of the names in use; names can be tried one by one, there is no list-all of names; also an account that took this choice back, until 90 days after the `published_at` of its withdrawal, because the signed withdrawal under the name key carries the name and the account | Accounts that did not publish in that network, and accounts published for full-handle lookup only (state 2): a record is signed for one key, so a copy of a full-handle record is refused under the name key by every honest node and dropped by every client, before any signature is checked. One exception, for an account that was findable by name before: a node that does not hold the withdrawal, or hides it, can serve the old name-key entry as a live one until 90 days after the entry's `published_at` (for a time set ahead of the clock see "Pre-dated replay of a handle entry" in section 2.12). The replication of handle records (milestone M2.5b, not built) closes it for honest nodes; for a node that hides the withdrawal the 90 days are the bound |
| Node serving a search by name, in any network the client queries | The name key searched, and with it the name: the key is a hash, but a guessed name is confirmed by hashing it; and when; also in a network where nobody published it. The client queries only the network the search was opened from unless the user chooses others (not built yet) | Who asked, if the client uses the same path as other reads |
| Node serving a handle lookup, in any network the client queries | The index key, and with it the handle looked up: the key is a hash, but anyone who can guess the name and knows the suffix confirms the guess. This happens **also in a network where the target did not publish**: the lookup there finds nothing but still sends the key. The client therefore queries only the network the search was opened from, unless the user chooses others (not built yet) | In the public network: who asked, if the client uses the same path as other reads. In a private network the connection proved the account, so the node knows who asked. In both: the content of any conversation |
| Attacker trying to squat or impersonate | Create an identity whose handle has the same `name`; try to match a victim's suffix, which would cost about 2^80 key generations (impractical), or only the 4-character display prefix (about 2^20, cheap, so the prefix is a convenience, not a proof); **appear as plain `alice`** where the real owner did not publish a handle, or where the client has not seen them, because the bare name is shown when the client sees no duplicate; fill the 8 slots of a full-handle key, or the 32 slots of a name key (cheap, because the name key has no suffix: the real account may then be missing from a search by name; the node holds at most `--max-handle-accounts-per-full-handle-key` and `--max-handle-accounts-per-name-key` accounts under a key and evicts none, [ADR 0030 §2.2](../adr/0030-usernames.md#22-the-store)); **fill a node's share for handle entries in one network** with many accounts (the handle records of a network take at most `--max-handle-share-percent` of `--max-total-bytes`, 25 percent by default, counted in encoded bytes with withdrawals and both index kinds; a record under a new key over it is answered `ShareFull` before any signature and none is evicted, a held key is still renewed, and each such account counts against the node's identity limit, so `--max-identities` bounds it too; built, [ADR 0030 §2.2 and §2.3](../adr/0030-usernames.md#22-the-store); the share is per network, of the stored bytes that the network has: a private network has 1/8 of `--max-total-bytes` and the public one the rest, [ADR 0038 §2.4](../adr/0038-client-access-to-the-networks-of-a-node.md#24-files-and-shares); this holds too for a node that takes no new accounts, where only the accounts that already hold a place can publish a new name; a name that the operator reserves later stays visible for at most 90 days after the publication time of its entry and can only be withdrawn; `--max-identities` times `--max-handle-records-per-account` bounds the handle rows of the accounts it admitted too); enumerate a name only by guessing `name#SUFFIX`, since there is no list-all; **as a contact of the user (accepted, or added by name), take the name of another contact** at any time: the desktop client then shows the start of the account number under both names in the list and in the head of the chat, and warns in the dialogs and over the composer of a contact that is not verified, but a person who does not read it can still write to the wrong account, and that account reads the message; or take a name that is only similar ("Ada L." beside "Ada"), which gets no mark. **Replay:** an old entry still inside its 90 days can be served by a node that never saw the newer entry or its withdrawal, so a client that reaches only such nodes sees a stale name until that entry expires (at most 90 days from its `published_at`) | Take over an existing `AccountId`, forge or alter an entry, produce a full-handle collision, or pass the safety-number check. In the desktop client also: be added, accepted or deleted without its own account number on the screen, put its name into a sentence, the title of a dialog or the label of a button of the app, receive what is sent in the chat of the real contact, or show "Verified" ([rules 12 and 13](desktop-client.md)). Forging or altering an entry is out of reach for an attacker with a quantum computer too, because every entry carries an `XEdDSA` and an ML-DSA-87 signature and a verifier requires both (built, [ADR 0030](../adr/0030-usernames.md)). Taking over an account, the collision and the safety-number check hold only against a classical attacker; for an attacker with a quantum computer, see [threat model §2.12](#212-an-attacker-with-a-quantum-computer-open-residuals) |

**A history that fills the disk and the unlock time (bounded).** Every text row of the local history is charged its stored length plus 1 024 bytes, and a profile holds at most 64 MiB of charged bytes (a setting from 4 to 64 MiB) and one conversation at most 32 MiB (from 1 to 32 MiB, at most half of the profile bound); [ADR 0028 §2.10](../adr/0028-where-rules-and-ports-live.md#210-the-local-chat-history), "Size bound", states the rule. `Database::open` reads and checks every row, so the bound is also the bound of the unlock time: the three full-history shapes measured on the reference box of that section (texts of 1 byte, 4 KiB and 257 991 bytes; a text is at most 60 000 bytes) open in 89 to 148 ms against the threshold of 300 ms. A contact who sends many long texts, or a user who writes many, can fill a conversation and, with a second one, the profile: from then on a send is refused before anything is sealed or fetched, a received text is shown once and not saved (its id is recorded, so a repeat is not shown again), and nothing is deleted by itself; the user deletes a conversation to make room. A bound set below what a conversation already holds deletes nothing. The counters are kept in the store and checked on every read (a counter that does not fit its rows is a store error, never a guess), and a total that is missing or below the counters is rebuilt from the counters inside the same transaction. Tests: `crates/core/src/history/tests.rs` (the charge and the admission table), `crates/store/tests/it/history/bound.rs` (real rows at and over each bound, a delete that makes room), `crates/store/src/history/tests.rs` (a refused write leaves the store unchanged, a damaged or missing counter) and the `history` tests of `pigeon-sdk` (the refusal before the first seal, the received text at a bound).

**A contact or stranger who fills the profile to slow the unlock (bounded for the capped families; the calls after the open are measured on the fill of the table, with the exclusions named below; the costs named at the end of this paragraph are outside both).** The open reads and checks every family, so the time of an unlock is the sum of the history, the outbox (unsent, queued, pending, awaiting and finished records) and the seen message ids. The threshold of the whole is 1 000 ms of the unlock in the release profile (`Database::open` and the record reads that follow it, ADR 0028 §2.10; the unlock budget of [ADR 0002 §2.5.1](../adr/0002-password-kdf.md)); it is measured on the reference box with every capped family full, at the default caps and at the range maximum of every outbox cap, and printed, never asserted ([ADR 0028 §2.10](../adr/0028-where-rules-and-ports-live.md#210-the-local-chat-history), "Cost of the whole open"; the numbers are in that table). The queued-bytes maximum is 32 MiB because 512 MiB took 1.93 s to open and, at 64 MiB, the open plus the delivery of the worst page by row id plus a send took 1 029 ms, and the awaiting-total maximum is 16 384 because the open plus the calls of a full profile took 1 061 ms at 65 536 and 1 095 ms at 32 768 with the message requests of the profile added; the finished-records maximum is 4 096, the queued-total maximum 8 192 and the queued per-account maximum 4 096 for the same reason (ADR 0028 §2.10, "Lowered maximum"). Test: `crates/store/tests/it/open_cost.rs` (nine ignored tests, run by hand). The cost of a send and of a history page after the open is bounded as well: the counts, the byte check and the delivery states read the names and the stored value lengths of the outbox ranges, one batched read serves the 50 messages of a page or the 16 conversations of a page of the conversation list, and the state of a queued or pending copy comes from its name (a queued name carries the kind of its copy), so no page reads the value of a queued copy and its cost does not grow with the queued bytes; the small records of awaiting and finished copies are read in one range for each account and family, never one by one, because a contact of 127 devices that never acknowledges makes each row list 127 of them. Measured on the full profile of the table (release, median of 5), the open plus the worst page after the open (50 sent rows of the longest text, asked by the lasting id of their rows, or 16 conversations, each with a contact, a newest message of the longest text and the delivery of an own newest message; with one queued copy for each row, with the largest queued copies of a contact of 127 devices shared by the rows, and with 127 copies that a node took for each row) plus a send took 804 to 885 ms on 2026-12-24 at the default caps and at the range maximum of every outbox cap, with texts of 60 000 bytes, and at most 900 ms on the later fill named below; the table is the figure and no bound for every fill is claimed. The 16 contacts of the page are at the largest record. The list of the open message requests is read page by page (`Handle::message_requests`): the order from the heads, and the contacts of at most 16 requests, with no check of a device key, so a device list of 1 024 entries costs a page the read of its bytes only. The largest page of the message requests (16) took 120 ms, with the session rows, the notices and the texts of the requests at their bounds; with the open and a send, in place of the page of the conversations, the sum is 910 ms (added) (method and figures: ADR 0021 §2.6.2, "How the caps and the delivery states are read"; ADR 0028 §2.10, "Cost of the whole open", "Cost of the conversation list" and "Cost of the request list"). Tests: `crates/store/tests/it/outbox/call_cost.rs` (a send reads no value of another queued copy and a page reads no value of a queued copy), `crates/store/src/outbox/by_id/tests.rs` (the batch gives the state of every id) and `crates/sqlcipher/src/backend/tests/operation_tests.rs` (the query plan of the walk). The seen base keys are capped per account (ADR 0014 §2.6.2, "The per-account list"): at most 64 live entries for a message request and 254 for an accepted contact or the own account, so no contact can grow the unlock cost without bound; a fresh state of an account at its cap is refused for good, nothing kept is evicted, and a replay of a kept first message stays refused until the wipe of its prekey pair. The cost of the cap falls on that account only: its new sessions wait until the pair wipe frees entries, about 60 days, at most about 120 days when the node does not confirm the new keys or when the queues of the device are not read to the end, and about 180 days with both, plus the time the profile stays closed (with no connection to the directory of the node they wait until there is one), while its held sessions and every other account are unaffected, and the replay protection is unchanged. One accepted account at the cap adds 0.333 ms of open (measured, ADR 0028 §2.10; the ceiling is 10 ms). The contact, session and notice rows of an account the user never accepted are held to the message requests: the profile holds at most 64 (`REQUEST_CAP`), each with at most 262 144 bytes of session rows, and the measurement of the whole open holds 64 worst requests and one accepted account at 254 entries (one worst request stores 473 280 bytes, 13 more than in the measured fill; one of 510 556 bytes with a filler document added 2.0 ms of open). At the cap the commit of a new request evicts the one first seen longest ago and never refuses it, so a flood of 64 new strangers flushes every unread request, with its texts; a request survives at least 63 new strangers who arrive after it ([ADR 0021 §2.7.1](../adr/0021-mailbox-write-permission.md#271-a-strangers-first-message-the-intro-queue-values-and-rules), "After the first message"). The intro limiter issues at most 200 tickets for one target device in any hour per custodian, with a burst of 5 per source prefix and target ([ADR 0021 §2.7.1](../adr/0021-mailbox-write-permission.md#271-a-strangers-first-message-the-intro-queue-values-and-rules), "Permission"), so that flood needs at least ceil(63 / 5) = 13 source prefixes and at least ceil(63 / 200) - 1 = 0 further hours through one custodian (that time divided by the number of custodians it uses). The own-device notices (at most 3 199, which only a holder of the seed can add) are read at the open for their layout alone and no key is checked; their list is a call after the open, held to the same sum as a page, and a key is checked for canonical form in every read that returns it, once for each distinct key of a read (ADR 0028 §2.10). The fill holds them, the observed set of the own account, the unsent texts at their bound, the request texts and 16 accepted contacts at the largest record: at the range maximum the open took 712.1 ms, the reads after it 56.1 ms, and the largest sum with a page and a send 900 ms (medians of one run), 902 ms with the local names and trust records of the page (added). The records of owed acknowledgements and of awaiting copies have since grown by the id of their network, at most 256 bytes each: about 58 ms more with the longest ids, so about 960 ms (computed, not measured). The 98 ms that are left to 1 000 ms are less than the spread of single reopens over all fills (701 to 714 ms on this one, up to 883 ms on an earlier one; with that open the sum is 1 071 ms, added), so the figure is a median and no bound for a single unlock or a loaded box is claimed. The families the user grows only by the user's own actions (correspondents, received grants and own records other than the notices, and the seen base keys of each accepted account) are outside this bound. *Not in the measured figure* ([ADR 0028 §2.10](../adr/0028-where-rules-and-ports-live.md#210-the-local-chat-history), "Outside the measured figure"): Strangers can fill the 64 request places with device lists of 1 024 revoked keys. The unlock checks none of those keys, so they cost bytes only, and those are in the figure (53.2 ms for the notices of the 64 requests and the 16 contacts, beside their part of the open). The number of accepted contacts has no cap: the unlock reads all records of each and its device notices a second time, and each contact at the largest record adds 1.24 ms with one session row of one byte (measured), 1.57 ms with its seen base keys at the cap too, and about 3.2 ms with 127 session rows of 262 144 bytes in all, for which an accepted contact has no byte bound (both computed). So the 1 000 ms hold for the measured fill and not for any number of contacts: about 62 or 30 further ones use up what is left, and about 21 when the 16 of the fill are that large too. An unlock that does not grow with their number is planned for milestone M2.10. The rows that a revoked key of a contact left are not looked for in the unlock: they are swept before the first use of a session, a queued copy or a received grant of that account and before the first receive ([ADR 0011 §2.6](../adr/0011-identity-signing-domains.md#264-identity-records-values-and-rules), point 6.5), and a sweep that fails refuses that send or receive. The first receive waits 144 ms for the 80 accounts of the fill and about 1.9 ms for each further contact that the idle profile has not swept yet; that growth ends in M2.10 too. A stranger can also make a first message expensive with a device list that revokes up to 1 023 keys. The transaction that stores the list deletes the rows of those keys, and its cost follows the rows the profile holds for them, never the length of the list: 6 store calls for any number of keys, and for a revoked key that holds a row the deletion in the families that hold it and in no other. A stranger pays for each session with one earlier message, and one request holds at most 64 seen base keys and 262 144 bytes of session rows; an accepted contact can hold a session for each of the 1 023 keys, because a key that becomes standby keeps its session until it is revoked, and has no byte bound. The first messages of strangers are limited to 200 tickets for one device in an hour at one custodian, so the time they can take is that of one custodian multiplied by the custodians of the device. An accepted contact that holds a write grant is not limited by the tickets, because its first messages also come through the mailbox: only the caps of the mailbox limit it, and the user can delete the contact. A whole first message with such a list took 294 ms at the cap of 64 requests, and 200 of them are 1.6 % of an hour for each custodian (computed); a newer list of an account already held, which revokes 1 023 other keys, took 381 ms, 2.1 % of an hour for a message request (computed), and 412 ms when 127 of those keys hold a session, so about 0.6 s for an accepted contact with a session for each of the 1 023 keys (computed); the first store of the list took 195 ms with no request held and 201 ms with 56, where a deletion key by key took 2.5 s (method and figures: ADR 0028 §2.10, "Outside the measured figure"). Each lookup by name still reads the large rows beside it, which makes every store call slower in a full profile; the lookup cost ends in milestone M2.10, which also checks the keys of a newer list fewer times and gives the session rows of an accepted contact a byte bound or a stated reason why they need none. A send permit reads the observed set and its anchor for their layout and checks no key; any fault in either refuses the send, and a stored removal refuses it also beside a damaged key of another device. The check of the own list runs on the owner thread and is outside the figure: 100 ms for each network that answers and 6 413 ms for 64, when the own list holds 1 024 entries (only a holder of the seed can make one), and 32.3 ms for a forged list of 1 024 entries from a chosen node (2 075 ms from 64), which reads nothing stored. The client sets how often: every network once at the start of the re-check, then each at its own random interval of 15 to 45 minutes, which is at most 0.23 % of the time of that thread when the picked nodes of all 64 networks serve a forged list; and, only while a grant for the other own devices is still to be sent, one fetch for each network and try, verified twice (about 65 ms, computed), with waits of 60 s doubling up to 16 minutes. A command given meanwhile waits for it. A stored contact whose only fault is a device key that is not canonical (only a writer that holds the database key can make one) holds up nothing of the others: it keeps its place in the lists and in the linking, its conversation is shown, the rotation of a mailbox and the settling of acknowledgements pass over it, the sweep still deletes for its other revoked keys, and a send to it is refused (`ContactMalformed`).

**A new device of a contact.** Whoever holds the seed of a contact can list a device of their own, and from then on what is sent to the contact is encrypted to it too. The safety number does not change. When a verified device list names a device that this device did not know, a notice is stored in the transaction that stores the list, so before anything is sent to that device and before a message from it is shown. The notice says that a device was added. It does not say who added it, or that the contact is safe or attacked: a new phone and a thief look the same. Sending is not held back: the message that learns the new device goes to it too. Not caught: the devices in the first list this device sees, also after the contact was deleted and added again; a list that a node withholds (nothing is sent to that device either); a device added and removed between two lists (only the removal is told, and nothing if a compaction dropped it); a holder of the seed who adds no device. A holder of the seed who replaces a device gives one line of each kind, as a changed phone does. A removed device whose identity key a thief holds can still write in the name of another device (ADR 0011, merge list, point 6.5). The verified mark speaks of the identity keys, and those are the keys that signed the new list, so an added device neither removes the mark nor blocks a send; the mark never said that only the contact holds them.

**Not built.** The rows of the swarm node, the bridge node, the node host, the members and administrators of two networks, the member node of a private network and whoever controls an announced address state a design with no code yet. The row of the network scanner is built for TCP: a private network has one TCP port and no QUIC listener. [The node guide](../guide/node.md) says that swarm storage and governance are not part of the node. The rows about handles and names describe what the node and the sdk build ([ADR 0030](../adr/0030-usernames.md)). The desktop client publishes the own username in the public network, finds a full username, searches by name in that network, lists every result with its account number (the 16 symbols of the suffix) and the mark "Not verified", says that a username is not unique, and adds the contact that the person picks. The client marks the contacts that are shown by the same name, and puts the mark "Not official" on an account that is not verified and has a name that looks like the name of the app or like a reserved name ([rule 13](desktop-client.md)). That mark is a hint: it does not find "Pigeon Support", "Support Team", a reserved word in another language, a badge or a sign in the name, or the letters of the number of another account behind the name, and no mark never means that an account is official. In the client, a search in another network and the choice of the network to publish in are not built. The rows of the gateway node, the node of a linking code, the node that holds an intro queue, the node that serves a fetch and the malicious node describe built surfaces.

Not protected in v1 (left for later phases): onion routing or OHTTP to hide the IP from the gateway (the client work of milestone M2.8, before Gate M2, that reads mailboxes through a relay hop hides the reader's IP from the serving node only), resistance to a global observer (a relay and a node that collude are one), and **deniability of contact**: the session binding of CB1 ([ADR 0011 §2.6.3](../adr/0011-identity-signing-domains.md#263-the-bound-reply-session-cb1)) is a signature by the sender's device, so a receiver could prove to others that the sender's device started a session with it (never any message content); the receiver discards the signature right after verifying it. Not built yet: today the clear envelope header of a `Put` names the sender's account and device. Who sends to whom will be hidden from every storing node by the adapted sealed sender over the v1 blob envelope: its design is in milestone M2.4 and it is built in milestone M2.8, before Gate M2. Once it is built, no clear account or device appears in any `Put` header, the linking `Put`s included; the web client gets it in milestone M4.

**The sender's records in the first message ([ADR 0011](../adr/0011-identity-signing-domains.md#the-records-in-the-first-message-frame-sizes-bucket)).** They travel inside the encrypted, padded plaintext ([ADR 0021 §2.0](../adr/0021-mailbox-write-permission.md#20-the-node-and-its-mailboxes-the-head-rules)). "Before" is the design in which the receiver fetched the sender's records from a node.

| Actor | Before | After |
|---|---|---|
| Recipient device | The sender's `IdentityDoc` and `DeviceList` from a fetch, if it reached a node that holds them | The same records, from the message; it decrypts, verifies them, then binds the session to the sender's device |
| Recipient mailbox node | The rows above: the sender's account and device id (envelope header), the mailbox id and its two random public keys (these name neither the recipient device nor its account), IPs, sizes, times | Unchanged; a record-carrying message is in the 16 KiB bucket or larger, so its size marks it |
| Replica nodes | As the mailbox node, without the clients' IPs | Unchanged |
| Node serving a record or bundle fetch | The sender's bundle fetch (this IP opens a session with that device), and at receive time the receiver's record fetch (this IP received from that account now): once per accepted contact and open when the node answers, and again every 15 s to 30 s while no node answers and a message of that contact waits, which adds only that it still waits | That a message came from a stranger, from an account whose request waits or with a forged claim: none of them starts a fetch at receive time. A reply goes out on the bound session (CB1, [ADR 0011 §2.6.3](../adr/0011-identity-signing-domains.md#263-the-bound-reply-session-cb1)): no bundle fetch for it, but one fetch of the sender's `DeviceList` before the first reply on each record in state `0x01` (once per new device address bound by CB1) (this IP is interested in that account) |
| Swarm readers | The records, in each network where the account publishes them | Unchanged |
| Wire observers | IPs, timing, padded sizes | Unchanged, except that a short record-carrying message is larger than a short later one |

The records in clear in the envelope were rejected: every node that stores or replicates the blob would get the sender's whole records, and the sender's whole account would be tied to every blob it stores; sealed sender would have to undo it ([ADR 0011](../adr/0011-identity-signing-domains.md#the-records-in-the-first-message-frame-sizes-bucket); the reasons are in [ADR 0011 §2.6.2](../adr/0011-identity-signing-domains.md#262-the-senders-records-in-the-first-message)). The mailbox key is random and names no device ([ADR 0021 §2.0](../adr/0021-mailbox-write-permission.md#20-the-node-and-its-mailboxes-the-head-rules), ADR 0021), so no key or record maps the sender's mailbox keys to its account. Everything on one connection to a node is still linked, whatever the client's `PeerId`: a bundle fetch and a `Put` on one connection tell the node which device the mailbox belongs to, without the key, which is why a client keeps own-mailbox requests and account-named requests on different connections ([ADR 0021 §2.13.1](../adr/0021-mailbox-write-permission.md#2131-connections-the-two-connection-rule-values-and-rules), amending ADR 0018 §3.1 item 2).

The mailbox key is not the device authentication key: each mailbox has its own random key,
in no record, and its own write key. Only holders of the write key, which the owner gives inside an end-to-end
encrypted session to the correspondents it accepts, can store a blob in the mailbox; a stranger's first message goes
to the device's intro queue, one blob per single-use ticket that the node issues under a rate limit. That holds only
against a classical attacker; for an attacker with a quantum computer, see section 2.12, "Mailbox and intro-queue
proofs". The per-actor before and after view, the stable-key linkage and the residuals are in
[ADR 0021](../adr/0021-mailbox-write-permission.md) (Accepted (design) on 2026-10-24; a custom construction, section 3).

A contact card names one to four node addresses, and the client dials them. The card codec checks the form of an address,
not its destination (`crates/sdk/src/contact_card.rs`, `MAX_CARD_NODES`); the dial does. An address that the person did not type
(a contact card, an invitation, a linking code, a device record) passes the dial filter of `pigeon-net` (`check_dial`) on every address it
resolves to, before any socket opens, so the author of a card cannot make the client connect to loopback, to the local network or to any
other range that is not public. A client setting, off by default, also admits the private ranges of RFC 1918, ULA and CGNAT, for a network that is private by
construction (`ThirdPartyAddresses::AdmitInternal`, the switch `--allow-internal-addresses` of the CLI, `crates/sdk/src/node_address/typed_nodes.rs`,
`crates/libp2p-client/src/resolve.rs`); loopback stays refused under both settings. A node that the person typed keeps loopback and LAN,
whoever else names it: the connector is given the typed nodes when it is built and compares an address as a parsed multiaddr with its node id,
so a node typed later is refused until the connector is rebuilt. When the filter refuses an address that someone else wrote and its node id
is the one node id that the person typed, the dial goes to the address the person typed, never to the refused one
(`TypedNodes::only_node_named_by`); the dial of the address in a linking code does not, the reply and the list fetch of the new device,
which come after it, do. So two people on one node who typed its address in two ways reach each other. An address that the filter admits is
dialled as written also when it names that node: a dial that does not come would tell the author of a card which node the person uses. The
add asks the nodes of a card (all but the first of two or more, which holds the mailbox) at the same time and waits for each of them (`Messenger::add_contact`,
`crates/sdk/src/messenger/contact_add.rs`), so an author who runs two of them does not see from the time between their requests that the
typed node was asked too. An add that started runs to its end also when the person leaves the screen (`Care::Whole`,
`crates/sdk/src/handle/interrupts.rs`); if the program ends first, every request has started already and all of them end together. The
author can still learn it from a later request, see the residual below. The node of the person sees the
lookup of that contact, as it sees the lookup of a username. Not
covered: two public spellings of one node, each of which is dialled as written, and a person who typed two node ids (the roles of the nodes
may be split), for whom the refusal stays. The handshake (TLS over TCP and QUIC) fails unless the peer proves the
peer id the card names, and the add does not tell the author of the card the result. That the address of the client reaches the nodes of the card is the design
([ADR 0021 section 4](../adr/0021-mailbox-write-permission.md#4-consequences), "Put target and intro custody").

**Residual, the nodes of a card are kept with the contact.** The nodes of a card that served the records the contact holds
after the add, at most three, are kept with the contact until the user adds it again or deletes it, also after a restart and
after the contact answers. The author of a card is not proven. Each time the client sends to that contact, tries a waiting
message again (waits grow to 16 minutes, for at most 7 days), confirms it or fetches its profile, these nodes, and the name
server of a node written as a name, learn the IP address of the user, that the user is online, and which account the request
is about. They can refuse to serve, delay a first message, or hide a newer device list. A kept node that answers with records
the client refuses makes each send, resend and confirm of that contact fail with an error: the text is not kept and no other
node is asked, until the user adds the contact again. They cannot read a message, change a key or make a contact verified.
Each address passes the dial filter at every dial as one that someone else wrote, unless the person typed that address on
this device; one that the filter refuses and that names the one node the person typed is asked at the typed address, and
the kept address stays the one of the card. The author can learn in this way that the person uses a certain node: a message,
a confirm and a profile fetch ask the kept nodes one after another and stop at the first one that answers, so a request that
comes late, or never, to the other nodes of the author shows that this node was asked before them and answered. The write
grant in a message to the author names the node of the person in any case, because the author must know where to write.
Before the add of a card the desktop client says that the app connects to one or more of these nodes at the press and
again later, also by itself, that their owners see when and from which internet address, and which account is asked for,
that they cannot read a message, and that the card does not prove who made it. It does not say the rest of this
residual: the name server, what such a node can refuse, delay or hide, and that the author can learn the node of the
person. Before the press of an add by username and of an accept it says that messages can go to the node of the other
person, and that its owner sees when and from which internet address the user connects
([desktop client, rule 30](desktop-client.md#29-closing-the-window-and-quitting)).
*Closes it:* for the IP address and the timing, the relay hop of the client, milestone M2.8, before Gate M2, with which the
two texts of the client change; for the hidden
device list, for the records the client refuses and for what the order of the fetches shows, the fetch of the identity
records from several nodes, milestone M2.6b,
which asks the own directory node and the kept nodes at the same time. The node that the write grant names stays known to the
contact. Rules and pins: [ADR 0021
§2.16.1](../adr/0021-mailbox-write-permission.md#2161-where-a-put-goes-values-and-rules), item 4.

**Residual, new messages wait behind a confirm at silent nodes.** The library runs one command at a time, and the read
of the inbox is a command. While a confirm waits for the nodes of a card that take the connection and never answer, the
new messages of every contact wait too: 210 seconds for one try, and a fifth of the time at most, because the client
rests four times as long as a failed try took. The first new try can follow the confirm of the add at once. Nothing is
lost, because the node keeps the messages, and the reads of the profile, such as the list and an open chat, do not
wait. *Closes it:* a bound of one request for that wait, planned for milestone M4.

A card is a claim, so it never names the node of a `Put`: the sealed write grant carries the node of the grantor's mailbox
inside the end-to-end encrypted payload, and a `Put` (the mailbox id and a write proof) goes only to the node of the grant
held ([ADR 0021 §2.16.1](../adr/0021-mailbox-write-permission.md#2161-where-a-put-goes-values-and-rules)). The node is a
canonical address of at most 255 bytes, checked where a grant is sealed, before a received or carried grant is stored,
and on load before every `Put`; a grant whose node fails the check, a grant of the held version that names another node
or key, and a lower version are dropped with a typed error and no log line; a carried grant (given by a device of the
same account) whose node is not a canonical address refuses the activation of the new device and stores nothing.
A contact is sent to, without its card at hand, through a `MessagingTarget` that the
sdk makes (`target_of_contact`) at the nodes kept with it or, with none, at the directory node of the device; the kind of a
target does not choose the node, so no node the grantor did not name sees its mailbox id beside its account. The
acknowledgement of a received text and a queued text copy go to the node of the grant held and move when it changes. The
fan-out that tells of a new grant and the answer to a contact that lost its grant use the
intro queue, and two accepted correspondents do not answer each other's grant-only answers across opens. A grant names the
one node of this run that reads the mailbox and holds its current registration; a device with no such node grants nothing.
A `Put` never goes to the node that serves the sender's own class U reads while the classes are split, so that node does not
link the mailbox id to the sender's account: a grant that names it counts as no grant where the route is chosen, so no
acknowledgement is queued for it, the send takes the intro queue, and a copy queued earlier ends (an acknowledgement) or
goes once through the intro queue (a text), so none holds the queue.

Residual, a node move: the registration of a mailbox is local to one node, so after the device changes the node that
reads its mailbox, the old node keeps the registration and the write key, and the contacts that hold the old grant still
name it. It applies only after a change of the class U node of the device, and only to contacts that hold the old grant.
Today a `Put` to an old node that is alive is taken and nobody reads it, and a `Put` to one that is dead stays queued
until its age limit; neither is answered `DENIED`, so no recovery starts. A grant for the new node changes nothing:
the move does not raise the version of the registration, so the contact refuses that grant (`ReceivedGrantConflict`),
keeps the old one and goes on writing to the old node. Each such text ends as failed at its sender, and the sender sees
it: at the age limit of 7 days when no node took it, and when the old node took it, once two waits of 72 hours for its
acknowledgement passed, the text sealed again between them, or at the first of them that ends after the age limit.
An end after the old node took the text also waits until the sender read its own mailbox to empty.
*Closes it:* milestone M2.6b, before Gate M2: the first registration at another node goes out with a new version, which
the contacts are told, and a `Put` whose grant node is gone goes to another holder of the mailbox, on the replication of
registrations and of message blobs of milestone M2.5. The effect is availability of those messages only: the old node
learns no more than any node that took a `Put` (the mailbox id, a blob of the size class of every message, the sender's
address). Bound and pin:
[ADR 0021 §2.16.1](../adr/0021-mailbox-write-permission.md#2161-where-a-put-goes-values-and-rules), item 2.
Another address of the same node is not a move: the registration stays, and the grant takes the new address. Each
active device of an accepted contact is told by one message through its intro queue, tried again while the app is
open, when this device has a session with the contact, holds a grant of it, or knows that a device of it was removed.
Somebody the user only added is otherwise sent nothing. A contact at another node may not get that message, or may
drop its grant: the two limits are in ADR 0021 section 2.15. A contact that holds an old grant while this device has no trace
of it (it was deleted and added again with no message since, or the profile file was put back from an older copy) learns
the new one from the next message this device sends it, or from the answer to a message of its own that comes through the
intro queue and that this device can open; a message on a session this device no longer has cannot be opened. For a
contact at another node that answer goes with the fan-out, minutes later (ADR 0021 section 2.7.1). Until then
a `Put` to an old address that is dead waits until its age limit. *Closes it:* a `Put` whose grant node is gone goes to another holder of the mailbox, milestone M2.6b.

A person may type a node as a plain name and a port (`mynode.example.org:2049`) instead of the address with the node id, which nobody can type. The client rules for that form: the name is ASCII letters, digits, hyphens and dots only, at most 253 characters, and the port is a TCP port from 1 to 65535, so a look-alike name written in another alphabet is refused before any lookup (`NodeEndpoint::parse`, `crates/sdk/src/node_address.rs`). The name is looked up at every connection, so the name server in use learns that the client uses that node and when it connects; the same holds for a name written in a contact card, an invitation or a linking code, which the client now resolves and dials as well, so the name server of a name chosen by the author of a card or an invitation learns the lookup and its time; every address it resolves to is checked before it is dialled, and a name that resolves to the unspecified address, a multicast address or the IPv4 broadcast address is refused (`check_destination`, `crates/sdk/src/node_address/destination.rs`). A name or an address that someone else wrote must also pass the dial filter on each address it resolves to, one refused address refusing the dial, while the name the person typed keeps loopback, home and local-network addresses (`Admission`, `DialRule` and the lookup in `crates/libp2p-client/src/resolve.rs`; the swarm of the client has no DNS transport, so the addresses checked are the addresses dialled). The first connection learns the node id from the authenticated handshake, never from a message or a name, under the time limit of a connection, and the stored address always keeps it (`/dns/<name>/tcp/<port>/p2p/<id>`); a later connection whose handshake proves another id is refused as "a different node answered" until the person explicitly accepts the new id (`reach_node` and `DifferentNode::accept_new_id`, `crates/sdk/src/node_address/reach.rs`; real nodes: `crates/libp2p-client/tests/it/typed_node.rs`). Pasting the full address or opening the address file still counts as checked by id. **Residual, first use (inherent):** a name carries no key, so the first connection to a node typed as a name can be redirected by whoever controls the name lookup of the client at that moment. The full address with the node id is the checked form, and the short form of the id on the screen lets a careful person compare it with the one the node's owner gave. Only the first connection is open: every later one is held to the stored id. Trusting the answer of the name lookup at every connection, without keeping the id, is refused.

**Residual, one source at the start (bounded today).** A node dials the peers of its cache, then the addresses of its public invitation (networks design 4.3.1, items 1 and 2). A round starts only while no peer is authenticated, so a node that joined from one invitation dials no other source once one of its peers answered, and its cache fills only from that round. A hostile inviter who hands out an invitation of nodes of its own is then the whole view of the new node, and the cache it keeps (which holds at most a fixed share of its entries per address group) holds only those peers. Every dial is pinned to the `PeerId` of its entry, so the inviter cannot make the node trust anyone else; it decides whom the node meets until another source runs, never which key answers for a `PeerId`. Bound today: no routing, replica or witness decision uses peers until the DHT and replication are built, so the effect is none. It becomes an eclipse of the new node once they do. It closes with the discovery work of milestone M2.4 (mDNS, the public provider record and peer exchange, in the order of the design): a node that bootstrapped from an invitation or its cache also runs the next discovery source once a peer has authenticated.

Denial of service: each incoming QUIC handshake costs asymmetric cryptography before the node can reject it. A spoofed
address gets no handshake, because the node first asks a source to show that it receives there (Retry); a flood from real
addresses is limited only by the firewall rule of the node guide; that is why QUIC is off by default in private networks ([threat model §3.1](#31-risks-and-points-to-verify); [ADR 0003 §3.3.1](../adr/0003-private-network-transport.md#331-denial-of-service-on-quic)).
The membership gate of private networks is a custom construction, reviewed on every transport
(its deny half is built, its certificate half is not built yet).
Until the certificate half exists (milestone M3), a private network admits over TCP every peer that completes `pnet` and TLS,
that is, any holder of the network key, with no certificate, and denies QUIC and circuit relay to everyone: a leaked network
key admits its holder until the key of every node of that network is replaced. Replacing keys arrives in milestone M3 too, and
until then a node takes the key only from a sealed file that no shipped program writes
([ADR 0003 §4](../adr/0003-private-network-transport.md#4-consequences), [ADR 0031 §5.8](../adr/0031-node-key-at-rest.md#58-the-pnet-key-in-the-harness-and-the-container)).
**Residual, the places of a private network (stated residual):** one holder of a leaked key, at one address, can take every
incoming place of that network on a node: 16 at the defaults, less one for each `--private-peer`. The cap of one source
prefix is 16 too, no place is kept for the listed peers (the handshake slots that are
kept for their addresses, section 2.9, are for an earlier stage), and the limit of 4 connections per peer id does not bind, because a
holder of the key makes as many peer ids as it wants. A listed peer that dials in is then refused as well; the connections
that are open, the dials of the node to its listed peers, the other networks and the public instance go on. *Closes it:* the
certificate half of the gate (milestone M3), which admits members only. Pinned by
`a_full_network_refuses_while_another_network_of_the_node_admits` (`crates/node/src/private_network/instance/tests.rs`).
The residuals that remain open on the node's connection gate are listed in section 2.9.

### 2.2 A thief with the disk or a copy of the database

Cannot open the data without the password: the wrap key is derived with Argon2id (floor of 256 MiB and t=3 on desktop)
and, at tier T1, combined with the factor of the OS credential store, which the thief must open as well (an unencrypted
collection reduces T1 to T2, section 2.3)
([ADR 0002 §2.1.1](../adr/0002-password-kdf.md#211-local-key-protection-the-scheme-and-its-rules);
[ADR 0002 §2.1.2](../adr/0002-password-kdf.md#212-argon2id-parameters-and-crates);
[how it works §3.5](../architecture/how-it-works.md#35-the-password-and-the-root-key)). On a Mac with
Apple silicon and macOS 26 or later a new account is at tier T0. The key in the security chip protects a copied disk:
without the chip of this Mac, the password alone opens nothing
([ADR 0008 §2.2](../adr/0008-keystore-second-factor.md#22-macos-secure-enclave-factor);
[ADR 0008 §2.12, rule 1](../adr/0008-keystore-second-factor.md#212-same-user-malware-and-the-chip-threat-note)). An old
copy of the key files still opens on the same Mac with the password of its time: a password change does not make a new
key in the chip. A chip that was reset, another Mac or a lost key file ends in a restore from the seed. Measured on one
MacBook with macOS 27.3.1, with an ad-hoc signature: a second build of another code hash loads the keys. Not tested: macOS
26, the documented minimum, a macOS upgrade and a second Mac. The hardware factor of Windows and Linux and the T0
no-password mode are designed but not built yet
([ADR 0008 §2.4](../adr/0008-keystore-second-factor.md#24-windows-and-linux-designs-each-is-validated-on-its-own)).
How much the disk alone is worth depends on the tier below. The attacker can roll the file back to an older valid copy
([ADR 0002 §2.10, R7](../adr/0002-password-kdf.md#210-memory-hygiene-summary-and-accepted-risks)). The
[CLI guide](../guide/cli.md#swap-and-hibernation) recommends OS disk encryption with encrypted swap
([ADR 0002 §2.10, R2](../adr/0002-password-kdf.md#210-memory-hygiene-summary-and-accepted-risks)).

**Signs that the app was used.** The password does not hide that Pigeon Swarm is or was on this computer. The app, the
profile folder with its file names, sizes and times, and on macOS small files and folders that the system keeps for
the app outside that folder (desktop client page, rule 25) show that it was started and about when. The settings file
in the profile folder is not encrypted: it names the saved nodes, four at most, and the language. The files and
folders that the system keeps stay when the profile is deleted. On macOS some empty folders with the id of the app in
their name stay also when the app is deleted: macOS refuses to delete them for the user. No account, contact or
message is known to be in any of these; whether the graphics functions that macOS keeps for the app depend on the text
of a page is not known. Not measured: what the file of the key store shows of the item of tier T1 without the login
password, and other records that a system keeps of started programs.

**T1 on macOS (built; the item rules ran on a real Mac, the unlock, lock and upgrade paths did not).** The item lives in `~/Library/Keychains/login.keychain-db`, encrypted under the
login password. Time Machine and Migration Assistant copy that file, so on such a copy T1 falls to the login password
(the Linux case of a collection under `~/.local/share/keyrings`): the thief needs the login password, then the Pigeon
password under Argon2id. The item is not synchronizable, so iCloud Keychain does not carry it off the device. The value
also passes through the memory of `securityd`, which runs as root; on the disk it can appear only in swap or a sleep
image, which macOS encrypts (to be confirmed on a Mac).

**The profile says how each contact was added and whether it ever wrote on this device.** The second fact outlives a
deleted history and goes with the contact. Neither leaves the device. Added by card does not mean verified. The own node
can hold a message back, so "none stored" is no proof that nobody wrote
([ADR 0011 §2.6.7](../adr/0011-identity-signing-domains.md#267-module-notes-the-stored-forms-and-rules-of-the-identity-records-sessions-and-first-messages-cratesstore-cratescore)).

**The rollback journal keeps the earlier version of every page a transaction changes.** `secure_delete` overwrites the pages of the database file only. With `journal_mode` `DELETE` SQLite first writes the original of each page it is about to change to the rollback journal, encrypted under the same database key, and deletes the journal file at commit without overwriting it, so its blocks stay on the disk until the medium reuses them. What can be left there is the earlier version of any changed page: deleted history rows and seen ids, superseded session states (the chain keys of an older ratchet step), deleted one-time prekey private keys and deleted write keys. A thief who holds the disk, the key file and the password (and, at tier T1, the factor of the credential store) can carve those blocks and decrypt their pages with the database key; an old session state can open a blob that a node kept of a message the user deleted. The bound is the content of the database file and of the live journal. On a copy-on-write file system (btrfs, APFS, ZFS) or a medium that remaps blocks, the earlier page of the database file itself can stay on the medium too, so the OS disk encryption recommended above is the only mitigation there; a file system that discards freed blocks only narrows the in-place case. A `MEMORY` or `OFF` journal would remove the residue and lose atomic commit across a power loss (a cut transaction leaves half-written pages, the page check refuses them and the profile is lost), so neither is used (residual R10 of [ADR 0002 §2.10](../adr/0002-password-kdf.md#210-memory-hygiene-summary-and-accepted-risks)).
*Closes it:* the work on the profile database at rest, milestone M2.10, before Gate M2: the journal is zero-filled before it is unlinked, and a profile on an unencrypted volume is reported. Bound, pins and acceptance date: residual R10 of [ADR 0002 §2.10](../adr/0002-password-kdf.md#210-memory-hygiene-summary-and-accepted-risks).

**A password change does not revoke an old key-file copy.** Changing the password only re-wraps the root key ([ADR 0002 §2.1.1](../adr/0002-password-kdf.md#211-local-key-protection-the-scheme-and-its-rules)): the root key and the database key stay the same, and the
database key is carried over byte for byte inside the key file (`crates/sdk/src/profile/key_protection/change.rs`). That
key is 32 random bytes made once per profile and wrapped under the root key, never derived from the password, so the
change has nothing to re-encrypt and nothing it could re-derive
([ADR 0002 §2.11](../adr/0002-password-kdf.md#211-the-database-key-is-random-and-wrapped-under-the-root-key-not-derived);
[ADR 0002 §2.1.1](../adr/0002-password-kdf.md#211-local-key-protection-the-scheme-and-its-rules)). A
copy of the key file made before the change (a backup, a synchronised folder, a disk image) is still wrapped under the
old password. That copy together with the old password unwraps the root key and then the database key, and so opens the
database file of the profile, a copy of it made before the change or after it. The new password protects only the key
file that is on disk now. On a profile that uses the OS credential store (tier T1) opening also needs the factor of that
store, which the change leaves as it is, so a thief of the old key file and the old password who has no access to that
store cannot open it. On a profile of tier T2 (the password alone) the old key file and the old password are enough. This
is by design (residual R9 of [ADR 0002 §2.10](../adr/0002-password-kdf.md#210-memory-hygiene-summary-and-accepted-risks)): a normal password change only re-wraps the root key. For a suspected
compromise there is an option that rotates the root key and rekeys the database; it is decided but not in this build.
Until it ships, an old key-file copy together with the old password stays an open residual. The user text says the same
(`docs/guide/cli.md`, `change-password`).
*Closes it:* the root-key and database-key rotation work, milestone M2.10, before Gate M2: it rotates both keys after a suspected compromise.
After that change a key file copied before it, together with the old password, no longer opens the database; it still
opens a copy of the database made before the change. Bound, pins and acceptance date: residual R9 of
[ADR 0002 §2.10](../adr/0002-password-kdf.md#210-memory-hygiene-summary-and-accepted-risks).

**Mailbox records bind their version, network and sender by record name only (native store).** The own-mailbox record
(`mailbox.own.v1.<network>`), the write-key record (`mailbox.write-key.v1.<mailbox id>.<version>`) and the received-grant
record (`grant.v1.<sender device address>.<network>`) are sealed under the root key, and the seal binds each private key
to its mailbox id and public half. It does not bind the registration version, the network or the sender: those sit in
the record name and in clear fields. A whole record copied to the name of another version, network or sender therefore
opens as the key it is. This is accepted on the native `SQLCipher` store, for two attacker cases:

- An attacker **with the database key** can move rows. That key is unwrapped from the root key and is resident with it
  while the account is unlocked, so this attacker already holds the mailbox key `MK` and every write key, and can sign
  any registration or `Put`. Binding the version, network or sender into the seal would add no protection.
- An attacker **without the database key** cannot move or edit a row unnoticed, and a part of the file restored on its
  own is refused at the open or, for an overflow page, at the read of its record. A page that fails its HMAC fails the operation with
  `StoreError::ContainerAuthentication`, also on an overflow page, because the store reads `PRAGMA cipher_status` after every
  statement (ADR 0002 §2.11.1; `every_op_on_a_tampered_page_fails_and_never_returns_a_changed_value`,
  `crates/store/tests/it/database/page_authentication.rs`). The page HMAC covers the page ciphertext, its IV and its
  page number only, so a page of an older copy put back at its own place passes it. Two attacks follow from that: a
  per-page rollback (the records of one leaf page roll back while the others stay current), and an older leaf whose
  cell points to an overflow page that now holds another record (a read returns the old local part of one record
  joined to the current tail of the other). The record layer of the store refuses both
  ([ADR 0002 §2.12](../adr/0002-password-kdf.md#212-record-tags-and-the-record-set-sum)): every row carries a tag
  over its name, its write sequence number and its value, checked at every read (`StoreError::RecordAuthentication`),
  and a head row holds a keyed sum of the tags of every row, checked at every open
  (`StoreError::RecordSetAuthentication`; `an_old_leaf_page_put_back_does_not_roll_back_its_records_alone` and
  `an_old_leaf_page_over_a_reused_overflow_page_does_not_join_two_records`,
  `crates/store/tests/it/database/page_authentication/splice.rs`); the open also checks that the names come in strictly
  increasing order, so an older interior page over current leaves of another layout, which keeps the set of rows but
  sends a lookup to the wrong leaf, is refused too, and runs `PRAGMA quick_check` in the same snapshot, so an older
  freelist trunk page (which still lists a page now in use, so the next write would overwrite a live leaf) or an older
  page 1 (first trunk, free-page count, page count) whose free list or page count differs from the current file is
  refused at the open (one that agrees with it changes nothing)
  (`an_older_freelist_trunk_or_header_put_back_fails_the_scan`,
  `crates/sqlcipher/src/backend/tests/page_tests.rs`). **Bound at rest, in session, and the cost to the user:**
  [ADR 0002 §2.12, "Bound"](../adr/0002-password-kdf.md#212-record-tags-and-the-record-set-sum) states them in full. In
  short: an open accepts only the whole set of rows of one committed state, so this attacker can only roll the whole
  file back to an older valid copy, which is the accepted risk R7 above, or make one record unreadable by putting back
  an older overflow page under its cell (refused at the read of that record, which then cannot be read, overwritten or
  deleted; the recovery is the seed, ADR 0001 §2.5.2). Inside one session (a writer of the file while the app runs,
  §2.3) a read can return an earlier whole value of a record, or no value, never a mixed one, until the next open,
  which refuses the file. The roll back is bounded by the version floor of the node: a rolled-back device holds a
  superseded write key or grant, and the node refuses it ([ADR 0021 §2.6.1](../adr/0021-mailbox-write-permission.md#261-revocation-of-the-permission-blocking-own-device-revoke-the-rotation-values-and-rules)).
  That bound covers the registration and the write permission only, not the persisted session ratchets in the same
  file, which a rolled-back file rolls back too, so that later sends reuse message keys, which shows an observer of the
  mailbox no more than a repeated ratchet header (a counter sent twice), because every plain ratchet and session-starting
  message has fresh bytes in its first cipher block
  ([ADR 0011](../adr/0011-identity-signing-domains.md#plain-ratchet-padding-padding-version-2)) (the peer refuses the repeated
  counters, and a blob already read opens again if a node serves it again; a residual of R7, with its cost, in
  [ADR 0002 §2.10](../adr/0002-password-kdf.md#210-memory-hygiene-summary-and-accepted-risks)).
  The copy also puts back an older list of every contact's devices and the session rows that a revocation had
  deleted. **Sending** to a key that the current list revokes is closed at a current node: the first send to a device
  after each profile open asks a node for the contact's list whatever the stored session says, and an answer that does
  not come seals nothing ([ADR 0011 §2.6.3](../adr/0011-identity-signing-domains.md#263-the-bound-reply-session-cb1), rule R4); what stays is the residual
  of [ADR 0014 §2.9](../adr/0014-identity-record-transport.md#29-replay-and-rollback-version-floors), residual R9 of ADR 0014 (a node
  that withholds the newer list). **Receiving** is bounded the same way: a thief who holds
  a revoked device of a contact, with its keys and its session, can still make the copy open a message on the rows and
  the older list it put back, but the message is returned with its text and **no sender**, because a message names its
  sender only when a list a node served in this open of the profile confirmed the device (the set of fetched device
  addresses is in memory and empty at every open, and the list a first message carries never confirms). At a node that
  serves the revoking list, no message of a removed device is shown as the contact's, whatever the number of messages or
  opens; unconfirmed messages are unbounded in number and shown with no sender name (availability, not integrity). The text of
  a message request is kept under its account, marked unconfirmed and bounded, and enters the chat only when the list served
  for the acceptance still names its device: the text of a removed device is deleted and counted, never shown as the
  contact's. A
  receiver with a directory connection makes that fetch itself: when a message of an accepted correspondent opened on a
  device that no list of this open names, it fetches the list of that contact and opens the message once more, so a message of
  the revoked device triggers the fetch that refuses it. While no node answers, the message waits at the node, unopened, for at
  most 10 minutes (a setting from 1 to 30 minutes, ADR 0002 §2.10, R7) and is then shown once with no sender, with no history
  row and no acknowledgement: a silent node delays the texts of contacts by at most that time in total for all of them (the mail
  behind a full page of 64 held messages waits with them) and never gets a false acknowledgement. A claim, a blob that does
  not open, a stranger and a sender of a message request trigger none. What stays is the same residual on the receive
  side: a node that withholds the revoking list, or an honest node that has not stored it, confirms the revoked device
  at the first fetch of the open. A removal publishes the new list to one node of each network of the account, so another
  node that served the account before is such a node until lists are copied between nodes, or until the owner runs
  `publish-device-list` with the address of that node and the network (closed by the second-source list fetch work, before
  Gate M2; the restored-profile detection work, before Gate M3, adds a fetch of every contact list after a detected
  restore; R7 row of ADR 0002 §2.10).

The argument holds only for a store that authenticates the record name together with the value. In the native store
the record tags do that above the record backend trait, so every backend inherits them
([ADR 0002 §2.12](../adr/0002-password-kdf.md#212-record-tags-and-the-record-set-sum);
[ADR 0028 §2.1](../adr/0028-where-rules-and-ports-live.md#21-the-store-port-the-trait-is-the-record-key-value-the-tags-are-above-it)).
The web store is not built yet: it is planned as a second backend behind that trait, page-encrypted SQLite in the
`SQLCipher` scheme, in milestone M4 ([ADR 0005](../adr/0005-web-client.md), gate G4). A second backend ships only
together with a restatement of this rationale for it ([ADR 0028 §3](../adr/0028-where-rules-and-ports-live.md#3-consequences),
residual 6), so until then the rationale covers the native `SQLCipher` store only. The store rules for received grants
are in [ADR 0021 §2.5.1](../adr/0021-mailbox-write-permission.md#251-the-write-permission-holders-grants-accepting-a-grant-the-store-rules-values-and-rules).
Bound, pins and closer: the row "Mailbox records bind their version, network and sender by record name
only" of [ADR 0021 §4](../adr/0021-mailbox-write-permission.md#4-consequences).

**A restored profile.** Restoring an old copy of the profile reuses ratchet keys, loses the messages the peer refuses and can show old messages again: this stays an accepted residual ([ADR 0002 §2.10, R7](../adr/0002-password-kdf.md#210-memory-hygiene-summary-and-accepted-risks)), since a password-only profile has nowhere to keep a counter a restore cannot rewind. The block leak it allows is not accepted: every plain ratchet message has fresh bytes in its first block ([ADR 0011](../adr/0011-identity-signing-domains.md#plain-ratchet-padding-padding-version-2); `PADDING_FRESH_BYTES`, `crates/core/src/padding.rs`).

**Secret pages can reach swap or a hibernation image.** Narrowed, not closed. Every fixed-length secret block (the
seed, the identity and root keys, the password and wrap keys, the second factor, the prekey secrets, the history key and
the rest) sits in a page-rounded mapping of its own that is `mlock`ed and, on Linux, marked `MADV_DONTDUMP`, so the OS
does not write it to swap or into a core dump; it is zeroed, unlocked and unmapped on drop
([ADR 0001 §2.7.1, rule 11](../adr/0001-seed-and-identity-derivation.md#271-rules-on-secret-types-and-libsignal-types);
[ADR 0001 §2.7.2, invariant 4](../adr/0001-seed-and-identity-derivation.md#272-invariants-on-secrets-items-1-to-5)). What stays outside it is in the bound below.

- *Attacker:* a thief with the disk. While the app is unlocked, the secrets that are not in locked pages may reach
  swap, and every page, locked or not, reaches a hibernation image when the machine hibernates. Neither is encrypted
  unless the user turned on OS disk encryption with encrypted swap, so the thief reads those secrets from the written
  pages without the password. Severity: MEDIUM.
- *Bound today:* only a machine whose swap or hibernation image is unencrypted, and only secrets that were in memory
  while the app was unlocked. Swap can then hold the variable-length secret buffers (`SecretPayload`, `PaddedPlaintext`,
  decrypted plaintexts, serialized session records, decrypted store rows, and the typed password and seed lines before
  they are parsed into their fixed-length types), the linking nonce, and a fixed-length block that took the unlocked
  heap form: a host that refuses the lock (a hard `RLIMIT_MEMLOCK` below the live secret pages; `harden_process` raises
  the soft limit to the hard one at start; the bounded client rows reach 2 669 pages at every cap at once, above the
  2 048 of the 8 MiB Linux default, with the received grants of device linking at one page (opened one at a time); past the limit later blocks
  take the heap form, in allocation order) writes one fixed line to standard error, once per process. Swap can also hold
  stack copies. Library copies that cannot be wiped are inherent and accepted: libsignal's `Copy` key types ([ADR 0001
  §2.7.1, rule 6](../adr/0001-seed-and-identity-derivation.md#271-rules-on-secret-types-and-libsignal-types)), the stack
  PRK and last output block of HKDF ([rule
  10](../adr/0001-seed-and-identity-derivation.md#271-rules-on-secret-types-and-libsignal-types)) and the password
  residues inside libraries ([ADR 0002 §2.10,
  R1](../adr/0002-password-kdf.md#210-memory-hygiene-summary-and-accepted-risks)). Our own stack temporaries are wiped
  when dropped, but a by-value move can leave an unwiped copy: the signing randomness of `IdentityPqKey` (one block per
  signature, our by-value `OneShotBlock`, and the copy that `ml-dsa` draws into its own stack) is not locked, and needs
  no lock, because the security of an ML-DSA key does not rest on that randomness (FIPS 204, section 3.4). The opened
  seed is decrypted in place inside its locked block. A hibernation image can hold everything. Windows refuses at start,
  so no Windows build without locked pages opens a profile; macOS locks the same blocks with `mlock`, without the
  Linux-only `MADV_DONTDUMP` mark. The
  [CLI guide](../guide/cli.md#swap-and-hibernation) recommends OS disk encryption with encrypted swap (above). Core
  dumps are off, and secret buffers are wiped on drop.
- *Closes it:* the variable-length buffers and the linking nonce move into locked memory and the hibernation image is
  covered (an encrypted image, or none), milestone M5; Windows locked pages (`VirtualLock`,
  `WerRegisterExcludedMemoryBlock`) come before Windows is admitted at start, milestone MPLAT. A host whose hard limit
  refuses the lock stays the user's to fix (raise the hard limit); it is reported, never silent. The library stack
  copies stay (above).

**Platforms.** Only Linux and macOS create or open a profile; every other native target refuses before it touches a
file.
Off unix nothing in `pigeon-platform` can yet prove a key file owner-only or make it so, so no such build may treat a key
file, a password file or a lock sidecar as protected.

- *Attacker:* a thief with the disk of a profile that a Windows build wrote without owner-only protection, or a
  user whose build on such a target takes an unprotected key file for a protected one.
- *Built:* the pure predicate `target_verdict` (`crates/platform/src/target_gate.rs`) admits only the OS names `linux`
  and `macos`, compared byte for byte; the `wasm` family is outside the rule and every other target, unknown names included, is refused. It reads
  `std::env::consts::OS` and `FAMILY` and takes no other input: no test switch, environment variable, feature or
  configuration value admits a target. Tests: `linux_is_admitted`, `windows_is_refused`, `macos_is_admitted`,
  `freebsd_is_refused`, `wasm_is_outside_the_rule`, `every_other_unix_target_is_refused`,
  `the_os_name_is_compared_byte_for_byte`, `the_macos_name_is_compared_byte_for_byte` (`target_gate/tests.rs`).
- *Built, choke points:* `harden_process` at process start, `ProfileLock::acquire` and the lock-free first-run check of
  the SDK ask for the clearance as their first statement. A refused target gets a typed refusal before any key file,
  lock, sidecar or database is created or read. Tests:
  `a_refused_target_is_the_typed_hardening_refusal` (`hardening/target_tests.rs`),
  `a_refused_target_takes_no_lock_and_creates_no_sidecar` and `a_refused_target_is_refused_before_the_path_is_looked_at`
  (`profile_lock/target_tests.rs`), `a_refused_target_reads_no_key_file_and_answers_the_refusal` and
  `a_refused_target_is_refused_before_the_password_is_read` (`pigeon-sdk`, `key_protection/plan/target_tests.rs`).
  `pigeon-cli`, `pigeon-node` and `pigeon-client` print the one fixed line and exit non-zero: the four variants that
  carry the refusal (`HardenError::TargetRefused`, `LockError::TargetRefused`, `ProfileError::TargetRefused` and
  `pigeon_platform::StartupError::Harden`) are `#[error(transparent)]`, so each prints the line unchanged. The line holds no path, no
  target name and no secret (`the_refusal_prints_the_fixed_line_and_carries_nothing`).
- *Built, off unix:* the owner-only checks, the owner-only restrictions, the lock sidecar restriction and the directory
  sync answer `io::ErrorKind::Unsupported`, never `true` or success, and an exclusive create creates nothing
  (`crates/fsio/src/off_unix.rs`, `crates/platform/src/key_files/off_unix.rs`; `off_unix_no_file_is_reported_owner_only`,
  `off_unix_a_restriction_to_the_owner_is_unsupported`, `off_unix_a_lock_sidecar_restriction_is_unsupported`,
  `off_unix_a_directory_sync_is_unsupported`, `off_unix_an_exclusive_create_creates_nothing`).
- *Bound today:* the refusal tests run on Linux. They drive the refused case through the clearance each choke point
  takes, because the predicate reads the constants of the build it runs in; the justfile clippy rows for
  `x86_64-pc-windows-msvc` and `aarch64-apple-darwin` type-check `pigeon-platform` for those targets, and no test runs
  on a real Windows. Another unix kernel (for example FreeBSD) is refused because it is not tested. On macOS the
  owner-only checks and restrictions, the lock sidecar and the directory barrier are the unix ones, and crash dumps are
  off by `RLIMIT_CORE` alone. macOS checks an extended ACL allow entry before the mode bits, so there every owner-only
  check also reads the extended ACL on the descriptor it judges (an ancestor or an entry of the data directory, or the
  folder of a new owner-only file, by a path that is never followed): a file or folder with an allow entry, for any principal, explicit or inherited, is
  never owner-only, deny entries pass (the `everyone deny delete` of a home folder) and an ACL that cannot be read is
  refused; the restriction of a key file removes every entry, and a new owner-only file is made only in a folder
  without an allow entry, which it would inherit
  ([ADR 0004 section 15](../adr/0004-crate-graph.md#15-the-macos-leaf-pigeon-macos) item 8). On Linux a POSIX ACL
  caps every named entry by its mask, which `st_mode` reports as the group bits, so the mode bits carry every grant.
  No build for Windows opens a profile
  before its lift (milestone MPLAT;
  [ADR 0004 §13.5](../adr/0004-crate-graph.md#135-decision-rows-about-the-crate-graph)), so what this page says about
  Windows (section 2.3: Credential Manager, Windows Hello) is design, not a build: the platform keychain, the
  owner-only access list, the power-loss barrier and crash dumps there are claimed only when that lift is built. The
  Secure Enclave factor (T0) of section 2.3 on macOS is built with a password; Touch ID and the no-password mode are not built yet.
- *macOS state:* no macOS build is supported or released. Run on a real Mac (Apple Silicon, macOS 27.3) on the landed
  code: the item rules of the macOS store, the owner-only checks with the extended ACL (a file whose mode bits say
  owner-only but whose ACL has an allow entry, for any principal, is refused; deny entries pass), the no-follow and descriptor checks, and the
  negative cases of the data directory. Two gaps stay open, and the platform release closes both: (1) the unlock, lock
  and upgrade paths of the Keychain adapter have not run against a real login Keychain; (2) the command-line client
  has run on a Mac only to print its version. A third is of the same kind: only parts of the repository
  have been built and run natively on a Mac: on macOS 27.3, some tests of the platform crates and of the desktop client,
  and test builds of the client with their window open; on macOS 27.3.1 (Apple Silicon), a debug build of the
  command-line client, which only printed its version, the tests of `pigeon-platform` (520 passed; the 34 ignored ones,
  among them those that use a login Keychain, did not run) and a small Swift program, with no Pigeon Swarm entry in the
  login Keychain before or after. A release build of the client and its local bundle with an
  ad-hoc signature were also made there (Apple M5). That bundle was opened on 2026-12-23 and 2026-12-24, on an empty
  profile with no account and not from the Finder; what its page showed was not checked. The whole test suite has
  not been run there. A Mac
  without a security chip that Pigeon Swarm can use has tier T1 only with a build that carries an Apple-issued
  signature: a login Keychain item whose access list admits any application of the user with no prompt (section 2.3,
  "T1 on macOS"). There a build without one, the local ad-hoc build of today among them, makes a password-only profile (T2)
  and shows its banner. On a real Mac an ad-hoc build was refused the item of another ad-hoc build, so a T1 profile of such
  a build would not open after an update. The cost against the thief of this section: the login password no longer
  stands before the profile, and the Pigeon password under Argon2id is the only secret to guess.
- *Closes it:* admitting a target is a change of the admitted list in code, made by the lift work of that platform
  after its own implementation is built (Windows in MPLAT). `wasm32` (the web client) is outside this rule: its store
  is a second backend behind the record backend trait of the store, with its own gate, in milestone M4 (not built yet;
  [ADR 0005](../adr/0005-web-client.md), gate G4).

**The optional retention of the local history.** The history of a conversation stays on the device until the user deletes it. A user who does not want a thief to read years of messages once the password is known (a thief who has the disk, the key file and the password) can turn on a retention rule that keeps only the newest 100 to 100 000 rows of each conversation and deletes the older ones, in transactions of at most 100 rows ([ADR 0028 §2.10](../adr/0028-where-rules-and-ports-live.md#210-the-local-chat-history), "Retention"). It is off by default, so the default is unchanged. The deleted rows are overwritten with zeros (`secure_delete`, [ADR 0002 §2.10](../adr/0002-password-kdf.md#210-memory-hygiene-summary-and-accepted-risks)), so no copy is left in a free page of the file. The earlier pages in the rollback journal are not covered by it (the paragraph on the rollback journal above). A copy of the database made before the prune still holds the rows, and so does a backup. The rule never deletes a row that a copy may still read back: one still queued or pending, or not yet acknowledged and still open to a new seal; a copy that only waits for the own mailbox holds no row. It runs once per open also when the node refuses the reads of the mailbox or the intro queue, so a node cannot keep the rows by refusing them (`a_new_open_deletes_the_old_rows_although_its_node_refuses_every_read_of_the_mailbox`). In an open account a run is not one block: at most 100 rows go after each command, and the others while no command waits. A program that waits in one receive after another gets one such part for each of them, and a receive waits at most 60 s: 15 716 old texts took 341 s beside receives of 2 s, and would take about 2.6 hours beside receives of 60 s (computed). Until the run ends, the rows it did not reach are still on the disk, and the call that set the rule answers only then. An account that is closed or locked in that time leaves them to the first run of the next open. That run begins with the first conversation again, so a program that always closes before its run has passed them all can leave the old rows of the last ones on the disk; a run passes 64 conversations with nothing to delete at a time (ADR 0028 section 2.9). An open that gets no receiver, because the node cannot be reached or refuses the registration, runs no prune: the rows above the count that were added since the last run, or that a run cut by a close did not reach, stay until an open that gets one, or until the user lowers the count; milestone M2.5, a mailbox at more than one node, closes it. It never removes a seen message id or an eviction watermark. The setting is a record under the record tag and the set sum, so an attacker with the disk cannot plant a small count to delete history. Tests: `a_chunk_stops_at_the_lowest_row_an_awaiting_copy_reads_back_and_keeps_it_readable`, `a_pending_text_of_the_account_keeps_every_row_under_an_active_rule` and `a_prune_removes_no_seen_id_and_no_watermark` (`crates/store/tests/it/history/retention.rs`).

### 2.3 Malware running as the same user

This is the class where the tiers differ. The second factor is bound to the device, not to the application
([threat model §3.1](#31-risks-and-points-to-verify)). Owner-only modes and ACLs give nothing against code running as
the same user on any platform; the extended ACL check of section 2.2 on macOS guards against other local users only.

**T1 sentence** ([ADR 0008 §2.3 rule 7 (b)](../adr/0008-keystore-second-factor.md#23-tiers-and-the-fallback-without-hardware)),
verbatim: "an unencrypted Secret Service collection (an empty login password, autologin, a collection stored in clear
under `~/.local/share/keyrings`) reduces T1 to T2, although the UI says "protected by your system login"; and other
processes of the same user can read the item, because Secret Service and Credential Manager have no per-app access
control, and the macOS Keychain item is created readable by any
application of the user, with only the system's partition check, and only by a build with an Apple-issued signature,
because a build with another signature could not have its item read by its next build, and an item of a build with no
signature would pass the partition check of every other unsigned program (rule 3)".

**T1 on Linux, residual accepted on 2026-11-04** ([ADR 0008 §2.3 rule 7 (b)](../adr/0008-keystore-second-factor.md#23-tiers-and-the-fallback-without-hardware)),
verbatim: "On Linux the 32-byte T1 value crosses the local session bus unencrypted (plain Secret Service session) at set-up and at each unlock. Unwiped copies stay in the D-Bus client buffers of the Pigeon process and in the bus daemon heap until reused, and can reach swap or a hibernation image. A process of the same user or root can read the value on the bus, which it can already do by asking for the item (ADR 0008 2.3 rule 7b). Another user cannot: non-unix addresses are refused and the bus peer uid is checked before the first byte. On a disk stolen without full-disk encryption, such a copy can reduce T1 to T2, password only under Argon2id, never below. The encrypted session is not used: it stops none of these attackers, and its crate form uses a non-cryptographic generator."

**T1 on Linux, another Secret Service provider** ([ADR 0008 §2.7](../adr/0008-keystore-second-factor.md#27-the-factor-port) and [ADR 0008 §3](../adr/0008-keystore-second-factor.md#3-consequences)):
each store holds a mark that the name of every T1 item carries, so when the bus name is owned by a new
provider with its own collections and the item is in the old store, unlock reports a temporary failure, not a lost key,
and the record of the item is kept. That failure has a reason of its own, `Temporary(AnotherStore)`, on Linux and on
macOS (`UnlockRefusal::AnotherKeyStore`), and the unlock screen of the desktop client says that a different key store
answered. On macOS a test program got this answer from a real login keychain that held no entry of Pigeon
Swarm (macOS 27.3, 2026-12-23). A keychain that holds the mark of another store was tried only with a stand-in, no
program with an Apple-issued signature has run this, and a build without one makes no item there. "Retry" is the suggested action. Only the confirm of the question "Is the old key store gone?" makes "Restore
from seed" the suggested one, and "Retry" stays offered beside it. The answer is held in
memory only, a new refusal starts without it, and it removes no key file, locator, record or item.
A new provider inside one operation cannot mix the two stores: every call after
the first goes to the process that answered the first one, and an item is created only in a store that holds the mark
of its name. The same process can still answer from a replaced database file (`gnome-keyring` loads one under the same
bus name), so a read, a removal and a creation search the mark of the name at the start and again at the end: when
the two answers differ, the result is a temporary failure, nothing is retired and no value comes out. A copy of the
same store that lacks a later item (a backup restore, a sync) looks the same at both ends, but a lost key or a final
absence counts only beside the witness of the name, an empty item written right after the item: a copy that lacks the
item also lacks its witness, so it reports a temporary failure and keeps the record; only a copy that is no state of
the store (one file per item, copied during a creation) can still do so, low and bounded (at most 8 records per
profile path per clean-up, the exposure of T1 reduced to T2 and never below). Two cases look the same at both ends and
stay open, each low and bounded in [ADR 0008 §3](../adr/0008-keystore-second-factor.md#3-consequences): a switch and a
switch back between the two searches can report a lost key or retire a record when the switch back lands before the
witness search, and needs two file replacements across a second boundary inside one operation, or a process of the
same user that could read the item anyway; and an object path that the new file reuses lets one replacement delete
one item of another application (a removal deletes at most the item and then its witness, each right after the
search that listed its path), while the value of such an item is never written and Pigeon keeps its record. A real loss that also takes the mark (a deleted or rebuilt login keyring) then
reads as temporary for good, with the same reason; the restore stays the secondary action until that confirm. Residual
R4, accepted on 2026-11-05,
verbatim: "After a Secret Service provider swap, a superseded or late-landed T1 item stays in the old store, named by a kept record, and is removed when that store answers again. While the old store is unreachable, an old copy of the wrap plus the password plus the old store files opens the root key: the exposure of T1 before the re-wrap."
A confirmed remove-anyway ([ADR 0008 §2.10](../adr/0008-keystore-second-factor.md#210-the-locator-file),
"Remove anyway") scopes that promise: an attempt record (`0x01`) of another boot whose store cannot be reached may be
forgotten, and its item, which never protected a durable wrap, then stays in that store with no record, with the
exposure of any T1 item to the same user; a superseded record (`0x02`) is never forgotten this way and keeps the R4
promise.

**T1 attempt names** ([ADR 0008 §2.10](../adr/0008-keystore-second-factor.md#210-the-locator-file)):
the name of each T1 item is written to a per-profile attempt list in the profile folder before the item is created, so
an item whose creation answered late is still found and removed. The names are not secret: they hold the boot, the
store mark and a clock, process id and counter, never a value or profile data.

**T1 on macOS (built; the item rules ran on a real Mac, the unlock, lock and upgrade paths did not)** ([ADR 0008 §2.3 rule 7 (b)](../adr/0008-keystore-second-factor.md#23-tiers-and-the-fallback-without-hardware)):
the item is a generic password in the login keychain whose access list admits any application, so any process of the
user can read it without a prompt (`crates/macos/src/sys/access.rs`), as on Linux and Windows; root can read it too. The system adds the creator's
partition to the item, taken from the signature of the program. This page claims no barrier against malware of the user
from it: what it stops for a build with an Apple-issued signature was not measured. For an ad-hoc signature the partition is the hash of the one
build, so the next build could not read the item; a build without an Apple-issued signature therefore makes no item and its
profile is T2, the password alone, with the banner. That follows from the signature of the program and from no switch, so
malware that starts the same program with another argument or variable does not change the tier.
On a real Mac an ad-hoc build that could not read the item of another build could delete it, so any process of the user can
destroy the item; the profile then needs a restore from the seed.
The item is the weakest case until a signed release binds the list to the creator; the unlock, lock and upgrade paths of the adapter have not yet run against a real login Keychain. A
list bound to the creator needs a signed release with a stable identity. Pigeon turns keychain dialogs off for its
process, so a locked keychain or a refusal is a retryable failure, never a dialog and never a lost key.

What same-user malware can do with the chip, per tier
([ADR 0008 §2.12](../adr/0008-keystore-second-factor.md#212-same-user-malware-and-the-chip-threat-note)). Tier T0 is
built on macOS with a password. Its no-password mode, and T0 on Windows and Linux, are designs
([ADR 0008 §2.4](../adr/0008-keystore-second-factor.md#24-windows-and-linux-designs-each-is-validated-on-its-own)):

- **T0, no-password mode.** It can ask the chip, but the hardware key's access policy makes the OS show a Touch ID or
  Windows Hello prompt. It cannot get the factor silently. It can still try to time its request to a moment when the
  user expects a prompt.
- **T0, with a password.** The key in the security chip does not protect against a program that runs as the same user.
  Any such program can ask the chip, and no question appears, because the key belongs to the Mac and not to Pigeon
  Swarm (K3). There the password is the only barrier: the malware needs it as well (a keylogger gives it).
- **T1.** Any process of the same user reads the item
  ([ADR 0008 §2.3 rule 7 (b)](../adr/0008-keystore-second-factor.md#23-tiers-and-the-fallback-without-hardware)).
  Presence does not apply.
- **T2.** There is no factor. The password is the only protection.

Tier definitions: T0 is a hardware factor, T1 a random value in the OS credential store, T2 no factor
([ADR 0008 §2.3](../adr/0008-keystore-second-factor.md#23-tiers-and-the-fallback-without-hardware)).
The no-password mode exists only at T0 and requires user presence at every unlock
([ADR 0002 §2.1.1](../adr/0002-password-kdf.md#211-local-key-protection-the-scheme-and-its-rules); [ADR 0008 §2.3 rule 2](../adr/0008-keystore-second-factor.md#23-tiers-and-the-fallback-without-hardware)).

What follows from it ([ADR 0008 §2.12](../adr/0008-keystore-second-factor.md#212-same-user-malware-and-the-chip-threat-note)):

- Presence protects only the no-password mode. With a password, T0 protects against a stolen or copied disk, not
  against code running as the user on the same machine. The UI and the documents must not say "hardware-protected"
  in a way that promises more (rule 1).
- Presence is not required in the password mode (rule 2).
- Presence does not help once the app is unlocked. Malware that reads the memory of the running process or replaces
  the application binary is outside this protection (rule 4).
- A user who picks the no-password wrap accepts that anyone who can pass the presence check on that device opens the
  data (rule 5).
- A program that runs as the same user can also change or delete the files of a profile. On a Mac it can write a key file
  that ends the app when the security chip loads it. The account is then opened again by a restore from the seed; no
  secret is exposed ([ADR 0008 §2.10](../adr/0008-keystore-second-factor.md#210-the-locator-file)).

**The desktop client (built; it runs on Linux, and the target gate admits macOS, where no build is supported yet).** Its rules do not narrow this class. While a profile is unlocked, secrets are
in clear in the client process and in the helper processes of the system webview, which `harden_process` does not
cover; what another process of the same user can read there depends on the operating system and was not measured
([desktop client §5.1](desktop-client.md#51-residuals)). On Linux the web process of WebKitGTK runs in a sandbox, so code
that takes it over through a hostile text does not see the data folder and has no network of its own. It still talks to
the network process, which has no sandbox, and on X11 to the X server
([desktop client, rule 36](desktop-client.md#212-no-switch-weakens-protection)). Where the system cannot run it, the
client does not start. The sandbox does not stop a program of
the user. What the window shows, a seed on screen included, such a process
can read through the accessibility interface of the system: on Linux with no permission, on macOS with the
Accessibility permission. A macOS build opens a profile (section 2.2, "Platforms") as a
local build, not a release, and no macOS build is supported; the residuals above were not measured on macOS, so there this describes the design.

### 2.4 A compromised operating system or hypervisor

Out of scope. Whoever controls the kernel, the hypervisor or the process memory reads the seed, the root key and every
session key directly ([ADR 0013 §2](../adr/0013-randomness.md#2-threat-model-decision-d1)). Process hardening (core dumps off, `mlock`
where it exists) lowers the exposure but does not change this ([ADR 0001 §2.7.2, invariant 4](../adr/0001-seed-and-identity-derivation.md#272-invariants-on-secrets-items-1-to-5)).
As built today, core dumps are off and every fixed-length secret block is `mlock`ed and, on Linux, marked
`MADV_DONTDUMP` ([ADR 0001 §2.7.1, rule 11](../adr/0001-seed-and-identity-derivation.md#271-rules-on-secret-types-and-libsignal-types));
the variable-length secret buffers are not locked yet. What that leaves open for a thief with the disk is recorded in
section 2.2, "Secret pages can reach swap or a hibernation image".
Residues of the password inside libraries that cannot be wiped, and a 256 MiB Argon2 matrix that cannot be locked in
memory, are accepted risks ([ADR 0002 §2.10, R1 and R2](../adr/0002-password-kdf.md#210-memory-hygiene-summary-and-accepted-risks)).

The other accepted risks of the password derivation, all from
[ADR 0002 §2.10](../adr/0002-password-kdf.md#210-memory-hygiene-summary-and-accepted-risks):

- R3: typed secrets, the shown seed and message text exist in buffers of the UI (the desktop client, below).
- R4: wasm linear memory only grows, so a zeroized Argon2 matrix stays committed to the web Worker.
- R5: the free-memory check on Linux is advisory (a race with other processes), and the OOM killer can still stop the
  process.
- R6: Unicode table drift. If a password normalizes differently after a table change, the user sees "wrong password"
  and can recover only from the seed, which may be lost.
- R7: a file can be rolled back to an older valid copy (also in section 2.2). A rollback of the profile file also rolls
  back the persisted session ratchets, which the version floor of the node does not bound: later sends reuse message keys,
  which shows an observer of the mailbox no more than a repeated ratchet header (a counter sent twice), because every
  plain ratchet and session-starting message has fresh bytes in its first cipher block
  ([ADR 0011](../adr/0011-identity-signing-domains.md#plain-ratchet-padding-padding-version-2)), and an old blob can open
  again. The rollback also brings back an older contact list: a send to a revoked key is closed at a current node by
  the first send per device after each open (section 2.2), and a message of a revoked device whose session the copy
  holds is shown with no sender until a list served in that open confirms the device (a receiver with a directory
  fetches that list when the message opens); only a node that withholds the revoking list
  makes it the contact's (section 2.2; the bound and the cost are in the R7 row of ADR 0002 §2.10).
- R8: a header raised on one reading of the machine can meet a smaller machine later; the last resort is the seed,
  never a silently weaker derivation.

In the desktop client (built; it runs on Linux, and the target gate admits macOS, where no build is supported yet) a
seed while it is shown, a typed secret and message text exist in buffers of the client process and in the helper
processes of the webview. The client zeroes the blocks that its Rust code frees. It cannot wipe the buffers in use or
the memory of the helper processes, and on Linux it does not wipe the blocks that code other than Rust frees. All of
these can reach swap or a hibernation image. On Linux a helper process has a core limit of 1, at which the kernel
starts no dump program, and an empty dump filter; what was measured, and the two cases in which a dump program may still start, are in
[desktop client §5.1](desktop-client.md#51-residuals). The shown seed is also the honest limit of
[ADR 0001 §2.5.1](../adr/0001-seed-and-identity-derivation.md#251-the-seed-in-cratescrypto-api-display-confirmation-sealed-seed).
What bounds the residue and what does not is in R3 of ADR 0002 §2.10. The rules of the client are in
[desktop client §2.3](desktop-client.md#23-secrets-in-the-state-of-the-ui); what stays open is in
[desktop client §5.1](desktop-client.md#51-residuals).

### 2.5 A weak or repeated random generator

In scope, while the rest of the system is honest: library bugs, faulty `RDRAND`/`RDSEED`, cloned virtual machines
and forks ([ADR 0013 §2](../adr/0013-randomness.md#2-threat-model-decision-d1)). Every random value starts from the
operating system generator, and a generator error stops the process. The seed cannot be hedged, because no secret
exists yet when it is made ([ADR 0013 §3.4](../adr/0013-randomness.md#34-where-hedging-is-impossible-and-what-covers-it-decision-d4)).

#### 2.5.1 Faulty cryptographic code or hardware

In scope, while the rest of the system is honest: a processor, a compiler or a library that gives a wrong cryptographic result. Before it handles any key, every native program compares seven fixed answers with known values and does not start if one differs; the SDK does the same before it opens or creates a profile and before it makes the keys of a new linked device ([ADR 0001 §2.15](../adr/0001-seed-and-identity-derivation.md)). This detects faults. It does not detect tampering: an attacker who can change the program can also change the check. It does not see a fault that appears after the start, a fault that the fixed inputs do not trigger, or one in the parts that ADR 0001 §2.15 lists as not covered.

### 2.6 A revoked device, and a thief who holds the seed

Revocation is a defence against one situation: a device that is gone and still locked. It is not a defence against
anyone who holds the seed, and a revoked device that still holds the seed is such a person. Both halves follow.

**What a seed holder can do.** The seed is sent to every device that is linked, and a device that is already linked
keeps it ([ADR 0025 §10, linking step 2](../adr/0025-device-linking-bundle.md#10-devices-the-user-steps)). It is not a take-back: the account-number
comparison at step 3 cannot recall it, and "only a new account stops someone who has it"
([ADR 0025 §10, linking step 3](../adr/0025-device-linking-bundle.md#10-devices-the-user-steps); [ADR 0001 §2.5.2](../adr/0001-seed-and-identity-derivation.md#252-recovery)).
The seed gives the identity key, and the identity key is the only authority over the `DeviceList` and the other
identity records: each record is self-certifying, so the dual signature is the authorization, and the node cannot tell
the holder from the owner ([ADR 0014 §2.4](../adr/0014-identity-record-transport.md#24-who-may-write)). So a revoked
device that still holds the seed can:

- **Sign a `DeviceList` v+1** and so re-authorize itself ([ADR 0014 §2.4, "What authorization does not give"](../adr/0014-identity-record-transport.md#24-who-may-write)).
  A revoked key never comes back, under any id ([ADR 0011 point 1](../adr/0011-identity-signing-domains.md#devicelist-keys-ids-and-the-merge)),
  so it does this with a new device authentication key, which the seed does not derive: each device makes its own
  ([ADR 0025 §10](../adr/0025-device-linking-bundle.md#10-devices-the-user-steps)). The node accepts the list, because it is signed by the
  identity and does not list a revoked key as active ([ADR 0014 §2.4, table, `DeviceList` row](../adr/0014-identity-record-transport.md#24-who-may-write)).
  Once a compaction dropped the tombstone of a revoked key, the holder can also list that same key again under a new
  `added_at` at or above the floor: it is a new listing, the same power as a new key, and the owner's devices raise
  `DeviceAdded` for it ([ADR 0011 point 7.8](../adr/0011-identity-signing-domains.md#devicelist-keys-ids-and-the-merge);
  [ADR 0027 §2.10](../adr/0027-own-device-list-change-notice.md#210-tombstone-compaction-the-observed-set-the-anchor-and-the-notices-under-a-floor)).
- **Publish bundles for any device id.** A node accepts a bundle or a prekey batch from the key that the list makes the
  active holder of that `device_id`, and nothing else ([ADR 0014 §2.4, table, bundle rows](../adr/0014-identity-record-transport.md#24-who-may-write)).
  Whoever signs the list chooses who holds each id from 1 to 127, and an id is reused once its holder is revoked
  ([ADR 0011 point 2](../adr/0011-identity-signing-domains.md#devicelist-keys-ids-and-the-merge)), so a seed holder
  can list its own key under any id and publish a bundle there. This is an inference from the two rules, not a
  separate rule of the ADR.
- **Do it without any visible change of identity.** The identity key and the `AccountId` are the same, so the
  protection that fires when the identity of a verified contact changes ([ADR 0025 §10, "Verification"](../adr/0025-device-linking-bundle.md#10-devices-the-user-steps))
  does not fire. A contact joins every newer signed `DeviceList` into the one it holds ([ADR 0011 point 4](../adr/0011-identity-signing-domains.md#devicelist-keys-ids-and-the-merge)).

- **Revoke the honest devices.** Revocation is also an operation of the identity key, and a revocation always wins in a
  merge ([ADR 0011 point 3](../adr/0011-identity-signing-domains.md#devicelist-keys-ids-and-the-merge)), so a seed
  holder can revoke the owner's devices and lock the owner out of the `DeviceList` (denial of service). The node accepts
  the list for the same reason as above ([ADR 0014 §2.4](../adr/0014-identity-record-transport.md#24-who-may-write)).
- **Read the whole history.** The history key derives only from the seed, so every device that holds the seed can
  decrypt every history object, and a revoked device that kept its copy of the seed is such a device
  ([ADR 0019 §2.10](../adr/0019-encrypted-history-format.md#210-who-can-decrypt-and-what-a-swarm-node-sees);
  [ADR 0019 §1, property 1](../adr/0019-encrypted-history-format.md#1-context)). Revocation does not cut this access,
  and no key rotation can
  ([ADR 0019 §2.3, rule 6](../adr/0019-encrypted-history-format.md#23-key-schedule-and-subkey-labels)). Only a new
  account, with a new seed, changes it ([ADR 0001 §2.5.2](../adr/0001-seed-and-identity-derivation.md#252-recovery)).

Nothing in the design stops this while the account lives. Revoking the device again does not help: the next list is
signed with the same seed. Only ending the account with a seal stops it, at each verifier the seal reaches (below,
"What a seal does and does not do").

**History after a revoke (decided on 2026-11-03; not built).** A revoked device keeps the seed, so no key excludes it
from the history: it can still derive the history key and decrypt every object, old and new
([ADR 0019 §2.3, rules 5 and 6](../adr/0019-encrypted-history-format.md#23-key-schedule-and-subkey-labels)). There are
no history epoch keys and no automatic wipe: a seed holder holds valid signing authority, so an automatic wipe order
would let a thief destroy the owner's history
([ADR 0027 §2.4](../adr/0027-own-device-list-change-notice.md#24-the-notices), "The removed device"). The rule is on the
node: a node serves, stores and deletes a history object only for a request authenticated by a device authentication key
that is active in the `DeviceList` of the account that the node holds
([ADR 0019 §2.10, "Who a node serves"](../adr/0019-encrypted-history-format.md#210-who-can-decrypt-and-what-a-swarm-node-sees)).
A revoke gives a notice on the remaining devices, and the history on the nodes is deleted only after the user confirms
it ([ADR 0025 §10, "Revoking a device"](../adr/0025-device-linking-bundle.md#10-devices-the-user-steps)). A new device,
linked or recovered from the seed, publishes its list to the directory first; a node takes the new key from the
holders of the `DeviceList` key
([ADR 0035 §2.7.4](../adr/0035-history-synchronisation.md#274-the-devicelist-source-and-freshness)), up to one
challenge lifetime later at a node that is not one of them (R9 of
[ADR 0035 §4.2](../adr/0035-history-synchronisation.md#42-residuals)), and refuses it until then
([ADR 0025 §10](../adr/0025-device-linking-bundle.md#10-devices-the-user-steps)). The rule has two limits, which
follow from the sections above. It holds only at an honest node that already holds the list that revokes the key (the
window below). And a seed holder can sign a new `DeviceList` that lists a new key of its own (first bullet above) and
is then an active device again, which can read, write and delete; the cost is a list that every other device of the
account sees. After a confirmed delete, a dishonest revoked device still keeps its local copy of the history, and the
seed. The two cases that were open are decided by
[ADR 0035 §2.7.4](../adr/0035-history-synchronisation.md#274-the-devicelist-source-and-freshness) (Accepted on
2026-12-10). First, how a
history node gets the current list: from the directory where the devices fetch their lists, a node that is not a
holder of the `DeviceList` key by a fetch from `m` of those holders that adds a new key only when all `m` serve it; a
list offered to a history node is taken for its revocations only and never adds a key, so a seed holder's list given
to a history node only serves nothing, and a split view of the holders is bounded by `a^m` (R8). The revoking device
also offers the revoking list to every holder of the account's history, and the daily client audit offers it again for
7 days, so a revoked key is refused at those holders from the push, and elsewhere at most one challenge lifetime after
the directory holders hold the list (R7). Second, a node that holds no list of the account fails closed: it refuses,
fetches, and never takes an older list a revoked device offers. The history synchronisation is built in milestone
M2.10. *Not built:* no node stores a history object before milestone M2.10, so the node rule, the notice and the
confirmed delete are a design with no code; the object format has no epoch keys (`crates/crypto/src/history/`), and no
history object is sent to a node before the padding function is built
([ADR 0019 §2.11](../adr/0019-encrypted-history-format.md#211-padding-a-rule-of-the-format-and-its-scheme)). What the rule leaves is the
signed residual "Reading history with the seed after a revoke", below.

**Reading history with the seed after a revoke (residual).**

- *Attacker:* a holder of the seed, a revoked device included.
- *Bound today:* it must publish a `DeviceList` that lists a key of its own and that every other device of the account
  sees, so the own-device notice fires ([ADR 0027 §2.4](../adr/0027-own-device-list-change-notice.md#24-the-notices));
  and its reads, writes and deletes are linked to the account at the node (section 2.1, row "Swarm node storing
  encrypted history"). This bound holds at an honest node from the moment it holds the revoking list: a holder of the
  `DeviceList` key from the first revoking list it takes, a holder of the account's history from the revoking device's
  push or, if the push missed it, the next daily audit, and any other node at most one challenge lifetime after the
  directory holders hold the list (R7 of [ADR 0035 §4.2](../adr/0035-history-synchronisation.md#42-residuals)). A
  list given to a history node only never adds a key; a node that is not a holder of the `DeviceList` key adds one only
  when all `m` holders it asks serve it, so a split view in which a seed holder's newer list reaches the history nodes
  and not the devices is bounded by `a^m` (R8); a node that holds no list fails closed
  ([ADR 0035 §2.7.4](../adr/0035-history-synchronisation.md#274-the-devicelist-source-and-freshness)). No node stores
  history before milestone M2.10.
- *What it does not stop:* reading every history object, old and new; and, once listed again, writing and deleting
  history objects at the same visible cost.
- *Closes it:* only a new account ([ADR 0001 §2.5.2](../adr/0001-seed-and-identity-derivation.md#252-recovery)). This is
  inherent: the seed is the account, and no key derived from it can exclude a holder of it.
- *Accepted:* signed residual, 2026-12-10.

**What revocation does protect against.**

- **A lost device that stays locked.** The data on the device is wrapped under the password and, at tier T1, the factor
  of the OS credential store or, at tier T0 on a Mac, the factor of the security chip, so the finder cannot read the seed or open a session
  ([ADR 0002 §2.1.1](../adr/0002-password-kdf.md#211-local-key-protection-the-scheme-and-its-rules); sections 2.2 and 2.3 above for the tiers and their
  limits). Revoking the device then ends its place in the `DeviceList`: contacts stop accepting it
  ([ADR 0025 §10, "Revoking a device"](../adr/0025-device-linking-bundle.md#10-devices-the-user-steps); the flow is F07, "Revoke a device; contacts stop accepting it, and the remaining devices rotate their mailbox write keys").
  Revocation always wins in a merge, and no merge brings a revoked key back
  ([ADR 0011 point 3](../adr/0011-identity-signing-domains.md#devicelist-keys-ids-and-the-merge)).
  If the device was unlocked when it was lost, or its password is known, this protection does not apply, because the
  device holds the seed.
- **Mailbox access on honest nodes.** A mailbox is registered and read with its own random mailbox key, which only the
  device that made it holds, never with the device authentication key
  ([ADR 0021 §2.1.1](../adr/0021-mailbox-write-permission.md#211-keys-and-identifiers-values-and-rules);
  [ADR 0021 §2.0](../adr/0021-mailbox-write-permission.md#20-the-node-and-its-mailboxes-the-head-rules)). A node therefore does not know which device a
  mailbox belongs to and does **not** refuse a revoked device's reads of its own mailboxes, and the remaining devices
  cannot remove them either ([ADR 0021 §2.0, "Mailbox key linkage"](../adr/0021-mailbox-write-permission.md#20-the-node-and-its-mailboxes-the-head-rules); flow F07). **What an
  own-device revocation does:** every remaining device of the account always replaces the write key of each of its own
  mailboxes (one registration per mailbox and one grant-only message per grantee, as when a contact is blocked), once
  the deadline of that mailbox has passed, with the registration on a class U connection and, when two nodes are reachable, on another node than the account-named
  `DeviceList` traffic, so that the publish time of the `DeviceList` does not link the mailboxes to the account ([ADR 0021 §2.6.1](../adr/0021-mailbox-write-permission.md#261-revocation-of-the-permission-blocking-own-device-revoke-the-rotation-values-and-rules),
  [ADR 0021 §2.13.1](../adr/0021-mailbox-write-permission.md#2131-connections-the-two-connection-rule-values-and-rules)).
  **The bound in force.** A device that learns a verified `DeviceList` of its own account that revokes a key it has not
  yet rotated for, or that signs one itself, stores a pending mark with one deadline per mailbox, drawn from the hedged
  generator uniformly over 1 h to 48 h after that moment (ADR 0021 Q12). The rotation starts at the first moment the
  app is open and the deadline has passed, while the app stays open or at its next open, and never before the deadline. A
  revocation learned before the deadline joins the same round; one learned after it opens a new round with its own
  draw, so a stream of revocations cannot postpone a rotation; a clock set back is clamped so that the deadline is never
  later than now plus 48 h ([ADR 0021 §2.6.1, "When the rotation runs" and "Rules of the pending mark"](../adr/0021-mailbox-write-permission.md#261-revocation-of-the-permission-blocking-own-device-revoke-the-rotation-values-and-rules)).
  A round ends when a node accepted version + 1. The contacts and the other devices of the account are told afterwards,
  from stored records, again and again while the app is open. A round that no node accepted is tried again, with no cap: after 60 s, the wait doubling up to 16 min, while the app stays
  open, and at once at the next open. While the app is open and the device is awake, the next attempt starts at most
  16 minutes and one tick of 10 seconds after the last one failed, later only by the call the account library is
  running at that moment; a clock set back restarts the wait. The old write keys end at the first attempt the node
  accepts. In the command-line client an open is a `receive --network <n>`: `receive` is the only command that drives
  the rotation, and only for the network it names, so a round of another network waits for a `receive` of that network,
  which rotates before it reads. From the moment a node holds the new version, the write keys that the revoked device
  holds for those mailboxes are refused there. That holds **against a classical attacker**: the new registration carries
  the new `WK_public`, so an attacker with a quantum computer who derives the private write key from it is not excluded
  by the rotation (section 2.12, "Mailbox and intro-queue proofs"). The rotation is not tied to a "stolen" mark.
  **What it does not do (residuals, all accepted).**
  - The revoked device still reads its own mailbox: the ciphertexts that contacts sent before they learned the
    revocation, encrypted to that device (F07). A locked device cannot sign the read (the key is inside SQLCipher); an
    unlocked one holds the seed (above).
  - It keeps the write grants that the account received from contacts until each contact rotates (a block, a reset or a
    revoke on the contact's side). It can use them for spam up to the per-mailbox cap. Contacts that learned the
    revocation drop its sessions and refuse its messages at the session layer; a contact that has not learned it yet
    accepts them (the F07 window).
  - **The grant-only messages link the new registration to the account and the device.** They are class N intro writes
    (never `Put`s, [ADR 0021 §2.16.1](../adr/0021-mailbox-write-permission.md#2161-where-a-put-goes-values-and-rules))
    with the clear v1 sender header and leave with the registration, so a node that holds the registration and sees them pairs
    the mailbox with the account and device by timing, whatever the random delay, which hides only the pairing with the
    `DeviceList`. Blocking a contact (not built yet) has the same property. It was accepted on 2026-10-30 until the
    adapted sealed sender removes the header, on the condition that the seam check confirms that the header can be
    replaced without a rewrite of the wire format
    ([ADR 0021 §7, Q14](../adr/0021-mailbox-write-permission.md#7-open-values-and-questions)).
    *Closes it:* the sealed sender work: its design is in milestone M2.4 and it is built in milestone M2.8, before Gate M2;
    once built, no clear account or device appears in any `Put` or intro blob header, the grant-only messages included.
  - The account's remaining devices get each new key as a grant over the own-device session, written into the sibling's
    intro queue, at most one blob per sibling and network in each run. A sibling that no node took the message for stays
    to be told and is asked for again while the app is open. One whose grant was lost with its custodian node or expired
    unread gets nothing more from that change (intro blobs are not replicated and expire after 30 days)
    ([ADR 0021 §2.6.1, "The account's own remaining devices"](../adr/0021-mailbox-write-permission.md#261-revocation-of-the-permission-blocking-own-device-revoke-the-rotation-values-and-rules)).
    The fallback of [ADR 0021 §7, Q13](../adr/0021-mailbox-write-permission.md#7-open-values-and-questions),
    in which such a sibling asks through the owner's intro queue after a `DENIED` and gets the grant back, **is not
    built**: it comes with the first design that lets a device write into a sibling's mailbox, in the sibling-fallback
    work of milestone PV. Its effect in v1 is none,
    because in v1 no device writes into a sibling's mailbox
    ([ADR 0025 §9.11, "Kind"](../adr/0025-device-linking-bundle.md#911-the-grants-that-did-not-fit-the-overflow-batches)), so a
    missed grant blocks no v1 write; a later change that makes a device write into a sibling's mailbox cannot rely on a
    recovery of a missed grant before that work is done.
  - A remaining device rotates only after it has learned the list and its deadline has passed (a delay of up to 48 h), and
    the node of its mailbox has answered. While the app is closed, the device sleeps or the node cannot be reached,
    the revoked device can still write into its mailbox, and no number of hours bounds that. Someone on the network
    path who keeps the device from its node keeps the old write key valid for that long; one dropped connection costs
    at most one wait. In the command-line client a device that only sends, or receives on another network, has not
    opened that network: the revoked device can fill the device's own mailbox of that network up to the byte cap of a
    mailbox ([ADR 0021
    §2.14.1](../adr/0021-mailbox-write-permission.md#2141-caps-on-the-node-the-byte-cap-of-a-mailbox-the-commit-time-values-and-rules)),
    and legitimate writes are refused at the cap until the next `receive --network` of that network.
  - **The retries can be seen.** The attempts of a waiting rotation follow a fixed spacing (60 s, doubling up to 16 min),
    so someone who watches the network of the device can guess that a rotation waits, and so that a device was removed in
    the last days. The class N node sees the accounts that still miss a message asked for again; it saw them at the first
    attempt.
  - A **stolen device that was unlocked, or whose password is known,** holds the seed. A revoked key never becomes active
    again ([ADR 0011 point 3](../adr/0011-identity-signing-domains.md#devicelist-keys-ids-and-the-merge)), so the holder signs a `DeviceList` that lists a **new**
    key of its own (first bullet above). **Detection:** every own `DeviceList` that reaches a device goes through one
    observation step, and a key added, a sibling or this device removed, or this device's place taken by a change that
    the device did not make through its own gated operation raises an own-device notice that stays pending, with no
    dismiss, until the user answers it, is reported again at every unlock and reaches the CLI and a bot as an event; the desktop client shows each notice until it is answered and locks when it reads that this device was removed; that read waits for no node, because the library answers reads of the profile while another call waits for one (the full screen is planned for milestone M4); the owned handle lists the pending changes, takes the answer of the user and wakes the app when a commit raises one, also when the stored notices cannot be read back for an event
    ([ADR 0027](../adr/0027-own-device-list-change-notice.md), [ADR 0028 §2.9](../adr/0028-where-rules-and-ports-live.md#29-the-owned-handle-the-owner-thread), `pigeon-sdk` `Profile::own_device_events`, `Handle::own_device_notices`; while
    unlocked the own list is also re-checked at a random interval of 15 to 45 minutes, drawn from the hedge key of the
    profile, and once at the unlock, before the first message goes out when the node asked in that network answers
    within 10 s, in the SDK, the desktop client and the command-line `receive`; the other commands run no such check. A
    node that cannot be reached, refuses, stays silent for longer or serves an old list lets a device that was removed
    while it was closed send until a later check; contacts and nodes that hold the newer list refuse it). It is detection, not prevention:
    the holder acts first, a device that is offline or eclipsed notices late (ADR 0027 R2), and nothing in the rotation
    stops that holder. The only remedy is a new account ([ADR 0001 §2.5.2](../adr/0001-seed-and-identity-derivation.md#252-recovery)).

  **A network that does not know a revocation yet (stated residual).** Each network holds its own copy of the device
  list, and a revocation is sent to one node of each network of the account that this device knows. Until one node of a
  network takes the list, the revoked device still proves the account there: it can read the directory of that network, so who is in it.
  A contact that asks a node of that network for the list still sees the device as active and encrypts new messages to
  it. The profile keeps the names of these networks from the transaction that commits the revocation, the person sees
  which they are, also after a restart, and the check of the own list in each network sends the list again without a
  new signature. The bound is that list, not time: a network whose nodes are down or refuse the list stays named and
  shown. The answer of one node ends the wait. A network whose
  node serves an older list again is named again by the next check that asks that node, and gets the list again; a node
  that shows this device the new list and others an older one is not noticed. A node of the public network can use this
  send: it serves an old list to everybody who asks, and whoever answers with the kept list is an active device of the
  account, once in each check. The fetch alone does not prove that, although its times and its address already point to
  it. The list itself is public. *Closes it:* milestone M2.8, in which these requests go through a relay hop, so the
  node does not see the address. A removed device sends nothing, so when a
  device removes itself, another device of the account tells the networks that are left. With no other active device, a private network is not told, because a device
  recovered from the seed cannot prove the account there yet. **Closed by**, for the node that hides the list: the
  copies of lists between the nodes of a network (milestone M2.5b); for the recovered device: the publication of its
  list in a private network (milestone M3) ([ADR 0025 §10](../adr/0025-device-linking-bundle.md#10-devices-the-user-steps)).
  A network that another device joined is
  known here from the newest identity document, which a revocation reads first at a node of the public network; when no
  node gives it, the result says that the networks of the account could not be checked. One public node that withholds
  the newer document hides that network, so it is neither told nor named, until this device asks another node. *Closes
  it:* milestone M2.6b, which reads own records from several nodes.

  What revocation also does: contacts stop encrypting to the revoked device (F07), so its mailbox holds only what contacts
  sent before they learned the revocation; the revoked device receives no new write key from anyone, its own devices
  included (received write keys are account-wide and travel only to active devices, at linking and, once own-device sync is built
  (milestone PV), by own-device sync); and the node purges the revoked key's intro queue and refuses its intro reads from the moment it
  holds a list that revokes the key (the window below; a list that the owner of a private network brings in deletes the queue
  seconds later or at its expiry: section 2.1, "Private networks on one node")
  ([ADR 0021 §2.6.1](../adr/0021-mailbox-write-permission.md#261-revocation-of-the-permission-blocking-own-device-revoke-the-rotation-values-and-rules)).

**The remedy is a new account.** When the seed may be in the wrong hands, the only thing that stops the holder is a
new identity ([ADR 0025 §10, linking step 3](../adr/0025-device-linking-bundle.md#10-devices-the-user-steps); [ADR 0001 §2.5.2](../adr/0001-seed-and-identity-derivation.md#252-recovery), "rotating the identity amounts to creating a new account").
The new account is not a move. The new account under the same seed that ADR 0012 §2.4 describes answers an algorithm
change, and v1 has no such flow and moves no account; when the seed may be exposed, v1 shows "a guidance screen, not a migration"
([ADR 0012 §10.4, "Same seed, new account"](../adr/0012-crypto-agility-and-pq-roadmap.md#104-what-forces-a-new-account)). A same-seed account would **not** stop a
seed thief in any case, who can derive the new identity as well
([ADR 0001 §2.4.1](../adr/0001-seed-and-identity-derivation.md#241-derivation-and-known-answers)): after the seed is exposed, the new
account must use a **new seed**. And there is no successor statement in v1
([ADR 0012 §5, question Q3](../adr/0012-crypto-agility-and-pq-roadmap.md#5-decided-values-q1-to-q9)): contacts do not follow the old account by
themselves, they must be told and must verify the new safety number. A later successor statement anchors on a
commitment in the `IdentityDoc` to a successor key that is not derived from the seed, and a successor verifies against
that pinned commitment ([ADR 0012 §10.4](../adr/0012-crypto-agility-and-pq-roadmap.md#104-what-forces-a-new-account)).

There is also a window. A node may hold a newer `DeviceList` that still lists a revoked key, until the list that revokes
it reaches the node. Until then the node does not know about the revocation, and the revoked key can still write its
bundle there. Once the node holds any signed list that revokes the key, no list of any version makes the key active
again on that node. A list revokes a key by a tombstone or by its signed checkpoint floor (the key omitted, first listed
below the floor; [ADR 0011 point 7](../adr/0011-identity-signing-domains.md#devicelist-keys-ids-and-the-merge)): a newer
list that lowers the floor or drops a tombstone without raising it is refused as `CONFLICT`, and an older list that
lists a compacted key is stale and revives nothing. A contact's existing session with the revoked device lasts until the contact holds a list that
revokes it
([ADR 0014 §2.4, "Revocations that arrive below the floor"](../adr/0014-identity-record-transport.md#24-who-may-write)).
The node stops serving a bundle signed by that key, and stops accepting its writes, only from the moment it holds a list
that revokes the key. Between the newer list and the revoking one, the key is still an active writer there and a new
session could start through that node
([ADR 0014 §2.4, table of both orders of arrival](../adr/0014-identity-record-transport.md#24-who-may-write)).

**What a seal does and does not do (designed; not built).** The account seal of
[ADR 0022](../adr/0022-account-seal.md) is the one record that stops a seed holder's later use of the account, which no
revocation above can do; it is a custom construction (section 3). Its record, absorbing rule and propagation are
Accepted (ADR 0022 sections 2.1 to 2.7 and 2.9). Its governance side
([ADR 0022 §2.8](../adr/0022-account-seal.md#28-owned-nodes-and-network-administration)), and the rules of its sections
2.4, 2.6 and 2.7 that rest on the witnesses, stand only with
[ADR 0024](../adr/0024-witnessed-governance-finality.md), which is **Proposed**. The rules that wait on ADR 0023 Q3(a),
Q3(b) and Q3(c) ([ADR 0023 §8](../adr/0023-node-reclaim-and-administrator-replacement.md#8-questions)) are provisional;
until they are decided, only the one-administrator handover is settled. Nothing of the seal is built: no node or client
holds or checks a seal today, so the bullets at the start of this section describe what a seed holder can do now.

- **What it ends.** A seal is the `account_id` signed with both identity keys and nothing else: no successor, no time,
  no version, no public keys ([ADR 0022 §2.1](../adr/0022-account-seal.md#21-the-record)). Whoever signs it, owner or
  seed holder, it means only "this account is over", so two seals are equivalent and a seal redirects no one
  ([ADR 0022 §2.3](../adr/0022-account-seal.md#23-why-this-is-not-the-rejected-move)). At each verifier that holds it,
  the account is sealed for good: the seal absorbs every later record and message of the account, in any order of
  arrival, and the state never goes back ([ADR 0022 §2.2](../adr/0022-account-seal.md#22-the-absorbing-rule)). A node
  refuses every later write for the account before any signature work and keeps the frozen `IdentityDoc` beside the
  seal, so any peer can verify it ([ADR 0022 §2.5](../adr/0022-account-seal.md#25-node-side-checks)); a sealed account
  costs a node no more than the per-account cap and no signature work
  ([ADR 0022 §4, "Better"](../adr/0022-account-seal.md#4-consequences)). A client stores the seal, deletes the
  account's sessions, drops its queued copies and blocks it, which rotates the write key away from it, in one
  transaction, and refuses a later message of the account before it verifies the records inside
  ([ADR 0022 §2.6](../adr/0022-account-seal.md#26-client-side-rules)). So that a seal reaches contacts whose sessions a
  revoking seed holder broke, a valid seal found in any decrypted frame is applied whatever happens to the rest of the
  frame, an exception to ADR 0011 point 6.5 and to the CB1 rules I1, I2 and I4; nothing else of such a frame is
  admitted
  ([ADR 0022 §2.6](../adr/0022-account-seal.md#26-client-side-rules)). An owned node is left without a remote owner
  until the host reclaims it: a denial of remote administration, never control
  ([ADR 0022 §2.8](../adr/0022-account-seal.md#28-owned-nodes-and-network-administration)). An attacker who forges
  `XEdDSA` with a quantum computer cannot forge a seal: it is verified only under the keys its `AccountId` commits to,
  the ML-DSA-87 key included ([ADR 0022 §4, residual risks](../adr/0022-account-seal.md#residual-risks)).
- **What it does not do.** It names no successor: a new account of the owner is a stranger to every contact, who must
  verify it in person ([ADR 0022 §2.3](../adr/0022-account-seal.md#23-why-this-is-not-the-rejected-move); R11 of
  [ADR 0022 §4](../adr/0022-account-seal.md#residual-risks)). It is not retroactive: it carries no trusted time, so what
  a verifier accepted before the seal reached it stays accepted
  ([ADR 0022 §2.2](../adr/0022-account-seal.md#22-the-absorbing-rule)). It does nothing at a verifier that never
  receives it (R1, below). It does not protect the old history: a seed holder still reads it (R10 of
  [ADR 0022 §4](../adr/0022-account-seal.md#residual-risks); the residual "Reading history with the seed after a revoke",
  above). And a seed holder can seal first and end the account for good (R3, below).
- **What it does to the swarm history.** A node that stores a seal of an account whose history rows it holds deletes
  them all (objects, stored proofs, delete records and gate records) after the seal's commit, and refuses every later
  history request, write and copy of the account
  ([ADR 0035 §2.7.10](../adr/0035-history-synchronisation.md#2710-rule-h-the-seal-paths)). So a seal, the owner's or a
  seed holder's, purges the account's swarm history at every node it reaches. It is not the automatic wipe that
  "History after a revoke" above refuses: no device of a sealed account is ever served again, and the seal is the
  account's own signed end. The local histories on the devices are not touched; a device that still needs the swarm history restores it
  before the account is sealed.
- **Detection on the owner's devices.** A device that receives a valid seal of its own account re-publishes it before it
  stops, so a seed holder cannot deliver the seal to the owner's devices only, silence them and keep the account toward
  everyone else. The stop shows "if you did not close it, someone else holds the recovery seed": a seed holder's seal
  becomes a detection. The same transaction deletes the own mailbox keys `MK` and `WK`, the private prekeys and the
  device authentication key, which the re-publication does not need
  ([ADR 0022 §2.6](../adr/0022-account-seal.md#26-client-side-rules);
  [§2.9](../adr/0022-account-seal.md#29-the-old-account-on-this-device-after-ca-03)). It is detection, not prevention:
  when the notice shows, the account is already ended.

**A verifier that never receives the seal (residuals R1 and R5 of ADR 0022).**

- *Attacker:* a seed holder that keeps using the account toward a verifier that no propagation path reaches.
- *Bound today:* none; the seal is not built. As designed, the seal is the highest-priority publication and travels by
  six paths: the swarm keys of the account in every listed network with a read-back, owned nodes, contacts, replication
  under the rule that any node storing a row of the account holds its seal, bridges, and the governance of every network
  the account administers ([ADR 0022 §2.7](../adr/0022-account-seal.md#27-propagation)). HIGH
  ([ADR 0022 §4, R1](../adr/0022-account-seal.md#residual-risks)).
- *Closes it:* inherent: a verifier cut off from every path cannot learn of the seal. Swarm seal propagation, a
  device that publishes the newer identity records a node lacks (flow F19, not built) and the bridge copy (flow F20,
  not built) narrow it as far as reachable ([ADR 0022 §4, R1](../adr/0022-account-seal.md#residual-risks)).
  Networks the `IdentityDoc` never listed and nodes that never held the account get no seal (R5, MEDIUM): inherent,
  since a node that holds no row of the account has nothing to refuse and receives the seal with the first row it takes
  (swarm seal propagation, milestone M2.9), and such a network is reached only by a bridge (flow F20, milestone M2.9)
  ([ADR 0022 §4, R5](../adr/0022-account-seal.md#residual-risks)).

**A seed holder seals first (residual R3 of ADR 0022).**

- *Attacker:* any holder of the seed, a revoked device included.
- *Bound today:* none; the seal is not built. As designed, the seal makes permanent a harm the seed holder can already
  do (it can revoke every device, above) and gives it nothing new: no successor, so its "new account" is a stranger to
  every contact; the owner's devices show the detection notice; a thief with an unlocked device but not the seed cannot
  seal without the password or presence, as for revoking
  ([ADR 0022 §2.4](../adr/0022-account-seal.md#24-who-may-issue-it-and-the-gate);
  [§4, abuse cases](../adr/0022-account-seal.md#abuse-cases)). LOW
  ([ADR 0022 §4, R3](../adr/0022-account-seal.md#residual-risks)).
- *Closes it:* inherent: anyone who holds the identity key may seal, and the design does not try to stop it
  ([ADR 0022 §2.4](../adr/0022-account-seal.md#24-who-may-issue-it-and-the-gate)).

**A mistaken seal (residual R2 of ADR 0022).**

- *Attacker:* none; the owner seals by mistake, or is pushed to.
- *Bound today:* none; the seal is not built. As designed, a seal is never undone; the gate, the acknowledgement and the
  order of the closing checklist come before it ([ADR 0022 §2.4](../adr/0022-account-seal.md#24-who-may-issue-it-and-the-gate)).
  MEDIUM ([ADR 0022 §4, R2](../adr/0022-account-seal.md#residual-risks)).
- *Closes it:* inherent: a seal that could be undone could be undone by a seed holder too, so permanence is the design
  ([ADR 0022 §2.2](../adr/0022-account-seal.md#22-the-absorbing-rule)). The gate and the acknowledgement are built with
  the issuing of a seal (milestone M2.9), the checklist on the seal screens (milestone M4).

**Sealing the only administrator (residual R4 of ADR 0022).**

- *Attacker:* a seed holder of the only administrator of a network, which races the owner's handover.
- *Bound today:* none; the seal and the governance log are not built. As designed, a seal of the only administrator
  freezes governance, and a seed holder can win the handover race; the owner hands over first and the handover is done
  only when final ([ADR 0022 §2.8](../adr/0022-account-seal.md#28-owned-nodes-and-network-administration)). MEDIUM
  ([ADR 0022 §4, R4](../adr/0022-account-seal.md#residual-risks)).
- *Closes it:* inherent: the seed holder holds the same key as the owner, so no rule can tell their handovers apart
  (as the governance timing below). The order is the closing checklist (milestone M2.9), and the handover shows done
  only when final on the seal screens (milestone M4).

**The sealing device links the old and the new account (residual R8 of ADR 0022).**

- *Attacker:* a node, or an observer of the network, that sees the sealing device's address and timing.
- *Bound today:* none; the seal is not built. As designed, the seal and every request of the new account use separate
  connections, so no shared connection links them; the address and the timing still do
  ([ADR 0022 §2.9](../adr/0022-account-seal.md#29-the-old-account-on-this-device-after-ca-03)). LOW to MEDIUM
  ([ADR 0022 §4, R8](../adr/0022-account-seal.md#residual-risks)).
- *Closes it:* inherent: v1 does not hide a client's address from the node it connects to, since onion routing and
  OHTTP are not in v1 (section 2.1, "Not protected in v1").

**Sealing an honest administrator raises the others' share (residual R14 of ADR 0022).**

- *Attacker:* a compromised co-administrator, whose share grows when the user seals an honest, exposed administrator.
- *Bound today:* none; the seal and the governance log are not built. MEDIUM with two administrators, LOW otherwise
  ([ADR 0022 §4, R14](../adr/0022-account-seal.md#residual-risks)).
- *Closes it:* the seal screens (milestone M4) show each remaining administrator and the share it gets before the user
  confirms ([ADR 0022 §4, R14](../adr/0022-account-seal.md#residual-risks)).

**Governance timing of a seal (residuals R13, R17 and R19 of ADR 0022; stands only with ADR 0024, Proposed).**

- *Attacker:* a seed holder of a network administrator, which can choose the moment of a seal; or a witness hosted by
  it that withholds its vote, in a network of at most three witnesses
  ([ADR 0022 §2.8](../adr/0022-account-seal.md#28-owned-nodes-and-network-administration)).
- *Bound today:* none; the seal, the governance log and witnessed finality are not built. As designed, a seal acts in
  governance through the witnesses at the moment it reaches them, and the log has no time to tell which approvals by the
  sealed key came first. An entry the witnesses justified before stands (R13, R17); an entry that needs the sealed key
  and is not justified when the seal reaches them dies, whoever approved it, the owner's own included (R19). So a seed
  holder can time a seal to cancel an honest administrator's concurrent approval or to keep its own node in a network,
  and in a frozen network such nodes stay for good. MEDIUM with one administrator, or with at most three witnesses one
  of which is malicious; LOW otherwise ([ADR 0022 §4, R13, R17, R19](../adr/0022-account-seal.md#residual-risks)). The
  mitigations: the client names every entry in flight and asks for an acknowledgement before it seals
  ([ADR 0022 §2.4](../adr/0022-account-seal.md#24-who-may-issue-it-and-the-gate)); the closing checklist hands over
  first, expels with the new account and seals last; and at least four witnesses
  ([ADR 0024 §3.1](../adr/0024-witnessed-governance-finality.md#31-few-member-nodes-and-the-cost-of-the-quorum)).
  Until witnessed finality is built, a seed holder of a sealed sole administrator keeps the power to sign spine entries
  and to rewrite the entries that are not final at heights where its key alone met the threshold
  ([ADR 0022 §2.8](../adr/0022-account-seal.md#28-owned-nodes-and-network-administration)).
- *Closes it:* inherent: the log cannot tell the owner's approval from the seed holder's, a rule by order keeps the
  seed holder's entry too, and a rule by content lets a seed holder expel the honest witnesses; this is the price of a
  seal that binds the seed holder ([ADR 0022 §2.8](../adr/0022-account-seal.md#28-owned-nodes-and-network-administration)).

**Reclaiming nodes and network administration.** A new account does not by itself take back what the old account
controls. Two more authorities of the old account are designed and not built yet (planned for milestone M3). Once they
are, the seed gives them to whoever holds it: ownership of the nodes it owns, so the holder administers them remotely
exactly like the owner, and administration of the private networks where it is an administrator
([ADR 0023 §1](../adr/0023-node-reclaim-and-administrator-replacement.md#1-context)). The seed-exposure guide of the
desktop client does not speak of them until then; from milestone M3 on it tells the user to reclaim owned nodes and
network administration.
[ADR 0023](../adr/0023-node-reclaim-and-administrator-replacement.md) designs both. It is **Proposed** and nothing in it
is built; the work is planned for milestone M3. Its questions Q1, Q2 and Q3 are recommendations pending a decision
([ADR 0023 §8](../adr/0023-node-reclaim-and-administrator-replacement.md#8-questions)), and nothing below treats them
as settled. The rules, their reasons and the residuals with their mitigations are in ADR 0023; this page keeps a short
summary per attacker.

**A node reclaim** ([ADR 0023 §2.1 to §2.4](../adr/0023-node-reclaim-and-administrator-replacement.md#21-the-host-reclaim-command)).
When it is built (milestone M3), a local command on the host, which needs no network access and no key of any account,
ends the remote ownership in one commit, and the new account redeems a single-use reclaim code as at first start. From
that commit the old owner is refused at its next request and its next stream item. A seed holder alone cannot start,
cancel or delay the reclaim, read or redeem its code, and cannot lock the user out of redeeming it; it does learn that a
reclaim happened. A data-directory backup taken before the reclaim brings the old owner back when it is restored; the
host then runs the command again
([ADR 0023 §2.1, RC5](../adr/0023-node-reclaim-and-administrator-replacement.md#21-the-host-reclaim-command)).
The reclaim does not undo what a remote owner committed before it, changes no membership, makes or removes no
administrator, leaves the mailboxes of either account alone, does not stop the leak of a join request in flight or
recall network keys delivered before it (R5), and does not protect against the host
([ADR 0023 §5, R9](../adr/0023-node-reclaim-and-administrator-replacement.md#5-residual-risks); section 2.8 below).

**The first-start code and the reclaim code** are secrets of one kind. Not built yet: the node shows them once, on a
terminal of the host, and never writes them, their verifier or a redemption to any log or error text. The work is
planned for milestone M3.

**An administrator replacement** ([ADR 0023 §2.5 to §2.7](../adr/0023-node-reclaim-and-administrator-replacement.md#25-replacing-an-administrator-by-the-majority-rule)).
When it is built (milestone M3), the exposed administrator A is replaced by one atomic operation, "replace A by A′",
under the existing majority rule, with a node ownership attestation and the added account's own consent, and it is final
only when the witnesses finalize it under [ADR 0024](../adr/0024-witnessed-governance-finality.md), which is also
**Proposed**; the handover is done only when the client shows it final. It does not let a seed holder win a majority it
does not have, and it does not save a network whose majority is lost. A seed holder that acts first can still stop it in
the cases that depend on the pending Q3 (a seal of A made first, dummy approvals as A), and the two-administrator
deadlock of [ADR 0022 §2.8](../adr/0022-account-seal.md#28-owned-nodes-and-network-administration) stands unless Q3(a)
is confirmed. Ownership is checked when an administrator is added, never afterwards.

**Residuals that stay open** ([ADR 0023 §5](../adr/0023-node-reclaim-and-administrator-replacement.md#5-residual-risks),
each with its mitigation there; section 3 of ADR 0023 for R1):

- **R1, one administrator, exposed seed:** of two conflicting replacements by the user and the seed holder, the one
  that becomes final first wins; while no witness is online the seed holder wins provisionally; without the key the
  network is lost.
- **R5, network keys already known:** `pnet` keys delivered to the old owner before the reclaim, or by a join request
  approved after it, are known to the seed holder, and a deadlocked or lost network cannot rotate its key.
- **R7, admissions and the attestation link nodes:** an admission records the owner account of the node it admits and
  a reclaim never updates it, so parties in two networks can link every owner's nodes; the governance log work
  (milestone M3) decides whether an admission carries the raw owner account or a per-network owner value.
- **R10, the reclaim code on the host:** the code can be read from the host's terminal and, by a one-off container,
  from the Docker logging driver; a seed holder that shares the user's source prefix (as behind one NAT) can use up that
  prefix's allowance for a window; mitigations: a refusal on a non-terminal, `docker exec -it` in the guide, and the
  user redeems from another network (ADR 0023 §5).
- **R11, a split vote completed by the seed holder:** when two honest administrators approve different operations at
  one height, the seed holder can choose which of them stands first, until an entry is final; it cannot make a
  non-approved operation stand.

### 2.7 The origin that serves the web client

The web client is less secure: whoever serves the code could modify it. The UI says so, and the recommendation is a
reproducible bundle served from a trusted origin ([threat model §3.1](#31-risks-and-points-to-verify)).
Process memory protection (invariant 4) cannot be achieved in a browser, and the browser cannot block screen capture
([ADR 0001 §2.7.2, invariant 4](../adr/0001-seed-and-identity-derivation.md#272-invariants-on-secrets-items-1-to-5)); the desktop
client has that protection on macOS only ([desktop client, rule 36](desktop-client.md#212-no-switch-weakens-protection)).

### 2.8 Someone who can write to the node's own disk

**Out of scope, and not detected.** The join of the `DeviceList`s that a node keeps for each account (the tombstones,
the version floors and the checkpoint floor of tombstone compaction,
[ADR 0014 §2.10](../adr/0014-identity-record-transport.md#210-what-a-node-stores-and-for-how-long) and
[ADR 0011 point 7](../adr/0011-identity-signing-domains.md#devicelist-keys-ids-and-the-merge)) has no integrity tag. A node
reads it back and rejects a join that does not parse or breaks the canonical rules of the checkpoint that bind a held
join (all but the two version bounds, which a lesson from a `CONFLICT` list can pass), but accepts one that is
syntactically valid. So an attacker who edits the node's database file can, for example, drop a tombstone or
lower the checkpoint floor, and the node will not notice. The node would then accept a bundle from a key that a
verified list had revoked, until it receives a list that revokes the key again, by a tombstone or by its floor.

**Why this is accepted.** Whoever can write to the node's disk can already serve stale records, drop any record or
refuse to store, and can replace the node's code with code that ignores every check. The node operator is trusted for
availability and sees metadata, nothing more ([threat model §2](#2-attacker-classes),
"Malicious node" row, and 2.1 above). A tag or a MAC kept on the same machine would need a key that the same attacker
can read, so it would add no protection, only the look of one. The signed records themselves are not affected: the
identity's two signatures cover each `DeviceList`, so an edited list does not verify at a contact, and the attacker can
withhold a revocation but cannot forge a list.

**What limits the damage.** The remedy is outside the node: a contact learns the tombstones of every verified list it
receives, from any node, even one below the list it holds
([ADR 0011 point 6](../adr/0011-identity-signing-domains.md#devicelist-keys-ids-and-the-merge)), so a node that
forgot a revocation does not make a contact accept the key again
([ADR 0014 §5, F5](../adr/0014-identity-record-transport.md#5-open-points-and-follow-ups)); and a node learns the
tombstones again from any verified list it is sent, also one below its floor
([ADR 0014 §2.4, "Revocations that arrive below the floor"](../adr/0014-identity-record-transport.md#24-who-may-write)),
which the owner's devices and the reconciliation between nodes are meant to offer. Other nodes keep their own joins and
are not affected by one node's disk. A user who suspects a node's disk was tampered with should stop using that node.
Detecting the edit on the node itself is not a goal of v1.

**An uninitialised-memory read through a planted `-wal` file (RUSTSEC-2026-0459, CVE-2026-119375), closed by the upgrade to `rusqlite` 0.42.0.**
`SQLite` before 3.54.0 returns uninitialised page-cache memory when a database is opened beside a `-wal` file whose page
size differs from the database's. Precondition: write access to the data directory, which is this section's attacker. The node refuses to start on a data
directory that another local user could write, or that sits below a directory such a user could write, and `health` reports
it unhealthy ([the node guide](../guide/node.md#the-data-directory)), so a misconfigured `umask` or volume does not create this attacker.
Severity by path: the node's `directory.db` (a WAL database whose query results are served to peers, so stale process
memory could leave the node) is MEDIUM; the store's SQLCipher profile database (rollback journal in `DELETE` mode, the
header is encrypted) is LOW. `rustix` 1.1.5 (RUSTSEC-2026-0486, an unsound extended-attribute call) is LOW: no code of
the workspace calls it. Closed by that upgrade: `rusqlite` 0.42.0 with `libsqlite3-sys` 0.40.0 bundles `SQLite` 3.54.1 in both
build shapes (the plain bundled build of `pigeon-node` alone, and the SQLCipher build of `pigeon-sqlcipher`, from
`sqlcipher-src` 420.0.0, SQLCipher 4.20.0), and `rustix` is 1.1.6. Two tests pin the linked library by reading
`sqlite_version()` from the connection: `backend::tests::the_linked_sqlite_of_a_keyed_connection_is_3_54_0_or_later`
(`pigeon-sqlcipher`) and `records::database_tests::the_writer_is_a_wal_connection_on_sqlite_3_54_0_or_later` (node). `rusqlite`
0.41 was refused: its `sqlcipher-src` carries `SQLite` 3.53.4, still affected, while `cargo deny` would have turned
green.

**Incorrect AVX-512 scalar multiplication in `curve25519-dalek` (RUSTSEC-2026-0620): closed.**
5.0.0 (`libsignal-core`, `ed25519-dalek` 3.0.0 and `x25519-dalek` 3.0.0, so libsignal and the `OpenMLS` provider) was
affected only with `--cfg curve25519_dalek_backend=avx512` or the `avx512ifma` and `avx512vl` target features, which no
build sets; closed by 5.1.0. The one 4.1.3 consumer, `snow` 0.10.0 (the `libp2p` noise handshake), left both
locks when TCP moved to TLS, so no affected version is in either lock and neither `deny.toml` nor `fuzz/deny.toml`
carries an ignore for it.

**Node secrets at rest ([ADR 0031](../adr/0031-node-key-at-rest.md), option B; built).** *Attacker:* whoever gets a copy of the node's data directory: a backup, a volume or disk snapshot, a copied Docker volume. *Bound:* the per-network identity key, the node secret and the `pnet` key are on disk only sealed under the operator key, which lives in an owner-only file outside the data directory; a copy of the data directory alone yields no secret, and a restore without the key file does not start. *Inherent:* the seal gives nothing against host root, a container escape, a reader of the node's memory, or a copy that also holds the operator key file (a host-level backup or snapshot); a writer of the data directory can put back an older sealed file, because the seal has no rollback counter. Operators keep the key file out of every backup of the data directory. The `pnet` key of a private network is built and loaded from its sealed file at start, and libp2p-pnet keeps it in memory, in copies that nothing wipes (ADR 0031, residual R4). This is not the tag that "Why this is accepted" above refuses as "only the look of one": that tag would sit with its key on the disk the attacker writes, and here the key file is outside the directory that the attacker of a copy reads.

**Large objects at rest ([ADR 0009 section 2.10](../adr/0009-data-plane.md#210-objects-of-a-node); built).** *What it
is:* the owner of a node can store files as objects, and can order the node to pull an object from other nodes. The node keeps the bytes as they were given to it, so the owner
must encrypt a file before he stores it; the command says so and cannot check it. *Attacker:* whoever reads the data
directory or a copy of it. *What he learns:* the ciphertext, and from the names and the database the object root, the
length and the network of each object. Whoever knows a root can recognise the object at another node. From an order of a
pull he learns more: the 1 to 8 addresses that the owner named, each with a `PeerId`, so which nodes the owner expects to
have that object. They are in the row of the object in `objects.db`, in the clear, from the order until the pull ends,
and no longer than the owner leaves the order there: a finished pull, a failed one and `object remove` each wipe them from
the database file (`secure_delete`), though freed blocks of the disk can keep them as they keep a root (below). A failed
pull leaves the root, the reason and the number of nodes asked until the owner orders again or removes it. The file is
`0600`, so on a running host only the user of the node and root read it. The log lines about a pull name neither the object
nor a node. Each instance of the node logs the `PeerId` of each peer that it connects to, so also of a node that it pulls from.
*What he does not
learn:* the content, without the key of the file, and the name of the file. A writer of the data directory can damage,
remove or add objects. A reader refuses each changed block, because it checks every block against the object root.

- *Residual, a removed object can still be on the disk (LOW).* `object remove` deletes the row and unlinks the two
  files. It does not overwrite them, and on flash or a file system that copies on write that would not help. *Attacker:*
  someone who takes the disk and later also gets the key of the file. *Bound:* the bytes are ciphertext, and the root is
  wiped from the database file. The root can stay in freed blocks of the disk, from the rollback journal and from the
  names of the files, until they are used again. *Closes it:* the design of file attachments (milestone M2.7), which
  says when a client deletes the key of a file; without that key the old bytes are of no use.

### 2.9 Denial of service against a node: open residuals

Every node sits behind a connection gate with fixed defaults: 118 established incoming connections, 128 incoming TCP connections and 256 incoming QUIC connections in their handshake, 4 connections per peer, 16 per source prefix, and 10 mailbox requests per second per
connection with a burst of 20 ([ADR 0021 §2.0](../adr/0021-mailbox-write-permission.md#20-the-node-and-its-mailboxes-the-head-rules), "connection and request
limits"). A connection that this node opened in the listener role counts as an incoming one everywhere: limits, bootstrap,
peer cache, request shares ([ADR 0034 §2.4](../adr/0034-node-peerid-proof-of-work.md#24-d-where-the-proof-travels-and-when-a-peer-checks-it)).
It holds no handshake slot: the gate checks the total before the dial, and every limit of an established connection
once it is open. A node makes such a dial when a peer that reached it through a relay asks for a direct connection
("Hole punching" below).
The gate acts after the transport accepted the connection. The things it does not close are recorded here.
Each one says what an attacker can do, the bound today, and what closes it.

**Handshake pool and established slots (accepted 2026-11-08, restated 2026-12-12).**

- *Attacker:* the 128 TCP handshake slots and the 118 established slots are shared by all sources. Sixteen IPv4 addresses
  that each hold 8 silent TCP connections (the pending share of a source prefix) fill the pool until the handshakes time
  out, 5 s by default, and renew them as they do (128 / 5 = 25.6 connections a second), so every other
  source is refused on TCP for as long as it goes on. Eight IPv4 addresses, when they complete their handshakes with a fresh
  key each (the per-peer share of 4 does not bind), hold the 103 established slots that are not reserved (all 118 when
  `--peer` lists no node) with one stream per connection per 60 s and no request. A configured `--peer` node keeps
  one of the 15 reserved slots, by the peer id its handshake authenticated; the reserve acts at the established stage only, so
  that node still needs a handshake slot to dial in, and the node's own redial of its `--peer` list is not counted by the
  pending pool. With an IPv6 listener (none by default) the same holds for IPv6 sources: an address that embeds an IPv4
  address (6to4, Teredo, the well-known NAT64 prefix, IPv4-mapped) counts as that IPv4 address, so one IPv4 address does
  either as on IPv4, and a native IPv6 source is also counted per `/48` and per `/32`, so 16 `/48`s in at least 4
  `/32`s fill the handshake pool, and 7 `/48`s in at least 2 `/32`s hold the 103 established slots that are not reserved
  (computed from the defaults). A host that receives the node's replies for a translation prefix (a 6to4 or Teredo relay,
  or a NAT64 translator, on the node's route to that prefix) can complete handshakes for any embedded IPv4 address. It is
  bounded only by the totals and the `--peer` reserve, the class of an on-path attacker. Without the fold it held as many
  `/56`s (6to4 and Teredo), so the fold does not widen it. Spoofed
  QUIC Initials take none of these slots: QUIC handshakes have slots of their own (see "QUIC Initial flood"). Open
  connections keep working; a client that is idle for 60 s is closed and is refused at its next connect
  (the stated residuals at the end of this section, "Residual, half-open and established
  connections").
- *Bound today* (restated 2026-12-11), verbatim in the stated residual "Residual, half-open and established connections" at the end of this section. The numbers are pinned by the tests in
  `crates/node/tests/integration/half_open.rs`, `crates/node/src/connection_gate/ledger/reserve_tests.rs` and `crates/node/src/connection_gate/ledger/ipv6_tests.rs`.
- *Restated 2026-12-11:* the stated residual "Restatement of the half-open residual, 2026-12-11" at the end of this section gives the numbers of the defaults after the handshake timeout, the pending share and the reserve; the 16 addresses (128 / 8) and the 7 addresses (ceil(103 / 16)) are computed from the defaults, not measured.
- *With private networks (2026-12-23, computed from the defaults):* the 118 established slots are the total of the node, and
  each private network takes 16 of them, so the public instance has fewer and they take fewer sources to hold:

  | Private networks | Slots of the public instance | IPv4 addresses that hold them, no `--peer` listed | The same, the whole reserve of 15 in use | Cap of one IPv6 `/32` | `/48`s that lock out one `/32` |
  | --- | --- | --- | --- | --- | --- |
  | 0 | 118 | 8 | 7 | 64 | 4 |
  | 1 | 102 | 7 | 6 | 55 | 4 |
  | 2 | 86 | 6 | 5 | 46 | 3 |
  | 3 | 70 | 5 | 4 | 37 | 3 |

  The cap of one IPv6 `/32` falls with the total (64 x slots / 118), so two `/32`s are still needed to hold the slots; its
  price is the last column. Each private network has a handshake pool of its own: 128 TCP slots, each held for at most
  5 s. Two of them are kept for each distinct IP address in its `--private-peer` list, 16 at most, and a handshake from
  such an address takes those first. The other slots are open to every source, 8 for each source prefix. A host without
  the network key fills the open slots from 16 IPv4 addresses with about 25 connections a second (from 14 with about 22
  a second when 8 addresses are listed), and need not send a byte. For as long as it goes on, nearly no node whose
  address is not listed can connect to this node in that network, while a listed one still can: 254 of 258 attempts from
  an address that is not listed were refused, and none of 204 from a listed one (measured on 2026-12-27 on one machine,
  with no delay on the link). In the first measurement, on 2026-12-26 and with no slot kept, 514 of 516 attempts were
  refused, and with 16 addresses the attacked node spent about 0.003 of one core, so its load does not show the attack.
  The kept slots do not count in the shares of a source prefix, so a host in the same IPv6 `/56`, `/48` or `/32` as a
  listed peer cannot use them up. When the handshake is done, the connection of the listed peer counts in those shares,
  against the finished connections of its prefix only. The kept slots are for TCP and for the handshake: no place among
  the established connections is kept (section 2.1, "Residual, the places of a private network"). Two cases stay open. A
  node whose address is not listed, or that connects from another address than the listed one, is refused like any other
  host. And a host that shares the address of a listed peer, behind the same router or the same carrier, can hold its
  two slots with one connection every 2.5 s; that keeps out the peer at that address and no other. Nothing cuts an open
  connection, but one that is idle for 60 s is closed (`--idle-timeout-secs`), and its peer then needs a handshake slot
  again. Until the replication of private networks is built, the instance serves only `identify`, which keeps no connection
  open, the forwarding between members and, on a node with a store cap, the stored objects of that network. A node with
  `--member-forwarding true` keeps up to 8 connections that its
  peers dialed open while nothing runs on them, those of its `--private-peer` list first; every other connected peer
  needs a slot again after about a minute. A node also keeps the connections that it dialed to its own list open at its
  end, which takes no slot of it and lasts until the other end closes them. The dials of the node to its own
  `--private-peer` list still go out and take no slot. A pull adds dials only to nodes of that list that it has no
  connection to ("The connections of a pull", below). The apps of people do not use this listener: they reach a private
  network through the client endpoint, which is the public instance and has its own pool. Pinned by
  `the_public_limits_beside_private_networks_are_those_of_the_threat_model`,
  `one_ipv6_32_never_holds_the_stranger_slots_beside_three_networks_and_two_do`,
  `the_open_slots_of_a_private_network_take_sixteen_to_fourteen_addresses` and
  `eight_prefixes_never_fill_the_slots_that_are_open_to_strangers` (`crates/node/src/config/private_networks/tests.rs`),
  and the tests of `crates/node/src/connection_gate/ledger/listed_tests.rs`. The closers are the ones below.
- *Closes it:* the per-IPv6-prefix connection cap work is built and narrows it further (the IPv6 `/48` and `/32` caps and the fold of 6to4, Teredo and NAT64 sources, ADR 0021 section 2.0, "IPv6 levels");
  the many-address remainder is measured and given an operator host rule by the distributed denial-of-service run work, before Gate M5. The
  handshake timeout is in the validated configuration (`--handshake-timeout-secs`), with a reserve of established slots for `--peer`
  nodes (`--peer-reserved-slots`) and a pending share (`--max-pending-per-prefix`); the IPv6 caps (`--max-pending-per-ipv6-48`, `--max-incoming-per-ipv6-48`, `--max-pending-per-ipv6-32`, `--max-incoming-per-ipv6-32`) cap connections above the IPv6 `/56`. A smaller share per
  prefix only changes how many addresses it takes, and addresses are cheap, so the class is narrowed, not closed. The
  listener of a private network keeps two handshake slots for each address in its `--private-peer` list. The handshake
  pool of that listener was measured on 2026-12-26, and again with the kept slots on 2026-12-27
  ([ADR 0009 §2.5, row d](../adr/0009-data-plane.md#25-required-work-in-order-the-conditions-of-the-s7-verdict)).

**IPv6 grouping.**

- *Attacker:* a source prefix is the unit of the limits (IPv4 /32, IPv6 /56). An IPv6 attacker holds many /56 prefixes,
  and an IPv4 attacker many addresses, so each prefix gets a fresh share of 16 connections; a native IPv6 source is also
  counted per `/48` (16 connections, 8 in their handshake) and per `/32` (64, 32), so a `/56` no longer gets a fresh share
  above its `/48`. An IPv6 address that embeds an IPv4 address is counted as that IPv4 address and gets no `/48` or `/32`
  count: IPv4-mapped, 6to4 (`2002::/16`), Teredo (`2001:0::/32`, its client address, the low 32 bits inverted, whatever the
  server, flags and port) and the NAT64 well-known prefix `64:ff9b::/96`, so none is a way around the IPv4 limit; the
  local-use NAT64 prefix `64:ff9b:1::/48` and network-specific prefixes are not folded and group as native IPv6. The
  fold is one function that every limit keyed by the source prefix shares (ADR 0021 section 2.0, "Source prefix
  grouping"). Folding gives an attacker no more than its IPv4 address, where one `/32` for all Teredo users would let a
  single attacker lock them out. The embedded address is a grouping key, never an identity: a completed TCP accept shows
  that the peer receives the node's replies at that address. A host that receives the node's replies for a translation
  prefix (a 6to4 or Teredo relay, or a NAT64 translator, on the node's route to that prefix) can complete handshakes for
  any embedded IPv4 address. It is bounded only by the totals and the `--peer` reserve, the class of an on-path attacker.
  Without the fold it held as many `/56`s (6to4 and Teredo), so the fold does not widen it. In addition, an attacker who
  holds the kept-bucket store at its total (`--max-parked-request-buckets`, default 65536) makes every source prefix that
  has no kept bucket start with an empty bucket, with no burst. Accepted residual (2026-11-04), verbatim in the stated residual "Residual, kept request buckets" at the end of this section
  ([ADR 0021 §2.0](../adr/0021-mailbox-write-permission.md#20-the-node-and-its-mailboxes-the-head-rules), "Source prefix grouping" and "Reconnecting does not
  bring back the burst").
- *Bound today:* prefixes are scarcer than keys, not unforgeable. The prefix limit raises the price of an attack and
  does not forbid it. The same prefix is the requester of the one-time prekey limit, so the same residual applies there
  ([ADR 0014 §2.7](../adr/0014-identity-record-transport.md#27-one-time-prekey-rate-limit)).
  For the kept buckets, the numbers at the defaults (how many source prefixes make the store drop a bucket, the
  handshake rate that keeps it at its total, the memory per kept bucket) are stated once, in the stated residual
  "Residual, kept request buckets" at the end of this section. A restart clears the kept buckets.
- *Closes it:* the per-IPv6-prefix connection cap work (/48, /32, 6to4, Teredo and NAT64 fold) is built, so a `/56` no longer gets a fresh share above its `/48` and `/32`; the remainder of many allocations is
  measured by the distributed denial-of-service run work, before Gate M5, which also measures the handshake rate that holding the kept-bucket store takes (the accepted text of "Residual, kept request buckets" at the end of this section leaves it unmeasured). A prefix stays cheap for whoever owns a large IPv6 allocation, so
  the class is narrowed, not closed. The fresh
  burst after a dropped bucket is closed: the kept buckets have their own validated total (default 65536, not below
  `--max-incoming-connections`, at most 262144), the store is indexed so closing a connection never scans it, and
  dropping a bucket is no reset, so while the store is at its total, and until a dropped bucket would have been full, a
  prefix with no kept bucket opens with an empty bucket. A prefix with `k` slots is therefore served at most
  `k x (burst + rate x t)` requests over `t` at any total. What is left of the kept buckets is the accepted residual
  above; the setting does not close the prefix-scarcity class.
- *Restated 2026-12-18 (the text above stays as signed):* every limit keyed by the source prefix counts a native IPv6
  source at its base prefix, its `/48` and its `/32` by the one level rule of ADR 0021 section 2.0 ("IPv6 levels"): the
  connection counts, the request, `Register` and kept buckets, the intro and linking shares, the publish and response
  shares, the notify streams, the mailbox slots and the open-challenge share; an IPv4 or folded source has the base level
  alone. An attacker that rotates the `/56` prefixes of one `/48` therefore gets that `/48`'s share of each limit and not
  a fresh share per `/56`, and what it needs to reach a total is a number of allocations: at the defaults 16 `/48`s in at
  least 4 `/32`s fill the handshake pool, and 4096 `/48`s (`ceil(65535 / 16)`) in at least 1024 `/32`s (`ceil(65535 / 64)`)
  hold the 65536 open challenges, with 16 per `/48` and 64 per `/32` (ADR 0021 section 2.0, "Challenge limits"). A
  reader that holds one open challenge is displaced before its time to live by 15 other `/56` prefixes of its `/48` or
  63 other `/48`s of its `/32`, each issuing inside the reader's window (it took 65535 other source prefixes before the
  levels; with 14 and 62 it is never displaced, because some attacker group then holds two and is the heaviest): a
  bounded residual, since a drop that never refuses has it at any cap per `/48` or `/32`. Computed
  from the defaults, not measured on a node. The class stays narrowed, not closed: whoever holds many allocations, or a
  provider that hands out every `/48` of its `/32`, pays the number of allocations above and no more. The displacement
  residual and the rest of the class are closed by the distributed denial-of-service run work, before Gate M5, which
  measures them. Pinned by
  `forty_base_prefixes_of_one_site_hold_at_most_sixteen_challenges_and_another_site_keeps_its_own` and
  `a_full_allocation_drops_inside_its_heaviest_site_the_one_with_the_oldest_challenge`,
  `a_lone_reader_is_displaced_by_fifteen_other_base_prefixes_of_its_site_and_not_by_fourteen` and
  `a_lone_reader_is_displaced_by_63_other_sites_of_its_allocation_and_not_by_62` (`crates/node/src/challenge.rs`).

**Stream count.**

- *Attacker:* one connection can open many request streams at once, and every stream whose request the node reads costs
  the node the read and the decode before the rate check: the rate check runs on a request that was already read and
  decoded, so the request rate bounds what the node serves, not what it reads
  ([ADR 0021 §2.0](../adr/0021-mailbox-write-permission.md#20-the-node-and-its-mailboxes-the-head-rules), "Streams per connection"). What it reads is
  bounded by the codec of the protocol: for `/pigeon/mailbox/1` `request_cap`
  (`crates/net/src/mailbox_v1/caps.rs`), which is `MAX_REQUEST_BYTES` except for the three linking kinds, and
  `MAX_REQUEST_BYTES` equals `MAX_PUT_REQUEST_BYTES` today (about 256 KiB, not 64 KiB); for `/pigeon/directory/0`
  `MAX_DIRECTORY_MESSAGE_BYTES` (64 KiB). A response of up to `MAX_RESPONSE_BYTES` (about 1 MiB) is held for a slow
  reader until the request timeout. An attacker that opens streams over the cap in a loop also made the library write
  one `WARN` line for each; and an attacker that makes requests that are dropped for their rate, or that resets a
  stream before its answer, could make the node write one line for each.
- *Bound today:* 4 inbound streams per connection for each of the two protocols (validated to
  1 to 99, so no value restores the library default of 100), 4 connections per peer, 16 per prefix, 118 established connections. For `/pigeon/mailbox/1` two budgets of bytes in flight bound the memory the protocol holds whatever the number
  of connections ([ADR 0021 §2.0](../adr/0021-mailbox-write-permission.md#20-the-node-and-its-mailboxes-the-head-rules), "Mailbox byte budgets"; the terms in
  [ADR 0021 §2.14](../adr/0021-mailbox-write-permission.md#214-cost-per-write-on-the-node)): a read budget of 128 MiB,
  reserved after the first byte of a request for the cap that byte names and held until the request is dropped, and a
  response budget of 128 MiB, reserved before the job is spawned and held until the write of the answer ends, of which one
  source prefix holds at most an eighth (16 MiB; the share applies to the response budget only), counted at its base prefix, its /48 (the same 16 MiB) and its /32 (64 MiB) for a native IPv6 source: eight /48s in at least two /32s hold the whole budget with stalled readers (7 x 16 = 112 MiB and one /32 of 64 MiB are below 128 MiB; computed). A request that does not fit
  is answered `INTERNAL` before its body is read. `/pigeon/directory/0` has the same two budgets (32 MiB each,
  `--directory-read-budget-mib` and `--directory-response-budget-mib`; one source prefix holds at most an eighth of the response
  budget, 4 MiB, held at its /48 as well and at most 16 MiB at its /32: eight /48s in at least two /32s hold the whole budget); a directory request that does not fit is dropped unanswered after its first byte. The transport windows are bounded
  by the stream limit `V = 2 x` the stream cap `+ 5` (13 at the default): stream `V + 1` is refused with a go-away (an honest peer
  closes the connection, one that ignores the go-away keeps at most `V` streams),
  the node does not serve `ping`, and the vendored `yamux` makes a stream hold at most about three times its 256 KiB credit
  whatever the frame size (residual below). The library's `WARN` line for a stream over
  the cap is hidden by the node's log filter at any `RUST_LOG` (`LOG_CAPS`, [log hygiene](logging.md));
  dropped requests, refusals over a budget and responses to requesters that went away are written as one `WARN` summary line
  per protocol every 60 s, with counts and no peer or address.
- *Residual, read budget held by eight source prefixes (accepted 2026-11-14; the numbers below accepted 2026-12-03):* the
  read budget has no per-prefix share (the codec has no peer and no address); one source prefix reaches
  `16 connections x 4 streams x 262 312 B` = 16 787 968 B, which is less than the read budget (134 217 728 B), seven reach
  117 515 776 B, which is less, and all 118 established connections reach 123 811 264 B, which is less as well (computed): at the defaults the established slots cannot hold the read budget, and the rest of this residual holds for an operator who raised `--max-incoming-connections` to 128 or lowered `--mailbox-read-budget-mib`, where eight prefixes reach 134 303 744 B, which is not less. That attacker opens 128 connections (eight prefixes at 16 each, which are all the established slots, 32 peer ids at 4
  connections each; the same 8 IPv4 addresses as the established slots of the first residual above)
  and 512 `Put` streams, sends **one byte on each** and stops: every stream holds a full reserve for as long as the node reads
  it, which is the node request timeout (30 s by default, at most 120 s), and the request rate does not apply before the read ends. It opens new streams
  as the node ends the old ones, so the effect lasts as long as the attacker keeps the eight prefixes at the cap. While it does,
  a request that does not fit the remaining read budget, a read or a write, is answered `INTERNAL`, never `INVALID`, never
  stored in part and never acknowledged; the memory stays inside the bound of ADR 0021 §2.14, so this is availability only.
  Requests already admitted are not affected: their reserves outlive the read timeout until their job ends, bounded by the
  job slots (80 x `MAX_REQUEST_BYTES`, about 20 MiB), and the peer cannot renew them. The client sees the answer at once for
  a request that fits the 256 KiB transport window; a `Put` above it ends when the client's own request timeout ends the
  stream (the node answered and dropped the stream, and the transport sends no reset to a client whose credit is spent), and
  nothing is stored and the budget is whole. The SDK returns `TransportError::Rejected(INTERNAL)` to its caller and does not
  send the request again on its own; the caller decides when to retry. No `--peer` is exempt from the stream cap or a budget.
  The cost of the attacker is eight prefixes and every established connection; a prefix is scarcer than a key but not unforgeable, as the
  "Handshake pool and established slots" and "IPv6 grouping" residuals above say. Pins:
  `a_put_over_budget_is_refused_without_reading_a_body_byte` and
  `the_budget_is_whole_after_an_answer_a_refusal_a_reset_and_a_timeout` (`crates/net/src/mailbox_v1/budget_tests.rs`),
  `one_prefix_cannot_hold_more_than_its_share` (`crates/node/src/node/mailbox_jobs/tests/budget_tests.rs`),
  `defaults_are_the_spec_row_values` (`crates/node/src/config/mailbox_budgets_tests.rs`) and
  `the_handshake_slots_take_sixteen_source_prefixes_and_the_established_slots_eight` (`crates/node/src/config/connection_defaults_tests.rs`).
- *Residual, read budget of the directory protocol held by eight source prefixes (stated residual, accepted 2026-11-22):* the directory read budget (`RBd`, 32 MiB) has no per-prefix share either
  (the codec has no peer and no address). One source prefix reaches `16 connections x 4 streams x 65 536 B` = 4 194 304 B
  (4 MiB), an eighth of it; eight prefixes reach `8 x 16 x 4 x 65 536 B` = 33 554 432 B, which is `RBd` exactly at 128 connections and 512 streams, and the 118 established connections of the defaults hold 472 streams, 30 932 992 B = 29.5 MiB, below `RBd` (computed): the residual needs an operator who raised `--max-incoming-connections` or lowered `--directory-read-budget-mib`. That attacker opens the directory streams of every established connection (512 at 128 connections), sends the first byte of a request
  that names the largest cap and stops: every stream holds a full reserve until the node's request timeout (30 s by default, at most 120 s) ends
  it, and the attacker opens new streams as the old ones end. While it does, every other directory request on that node, a fetch
  of a record or of a bundle included, is dropped unanswered after its first byte (never answered `INTERNAL`: the directory answers `INTERNAL` only for a fault of the node) and
  counted as `over_budget` in the 60 s summary line. It is availability only: nothing is stored in part or acknowledged, the memory
  stays inside the bound of ADR 0021 §2.14, and the SDK returns a typed transport error to its caller and never sends the request
  again on its own. The cost of the attacker is eight prefixes and every established connection. Pinned by
  `a_directory_request_over_the_read_budget_is_dropped_at_the_first_byte` (`crates/net/src/directory/tests/read_budget.rs`). Closer: the
  distributed denial-of-service run work, before Gate M5, which measures it; a per-prefix share of `RBd` would narrow it and is
  decided with that run.
- *Residual, transport receive windows (stated residual; accepted 2026-11-22 with the numbers at the defaults):* a peer that opens up to `V` streams on a connection (13 at the default) and sends on each, while the node
  cannot read them because its own write on the stream is blocked (the peer does not read), makes the node hold up to
  `H = 3 x 256 KiB + 14 880 B` = 801 312 B per stream (`f` about 3.06 of the 256 KiB credit; without the vendored `yamux` 1-byte
  frames held about 64 times the credit). **Computed** at the defaults: 9.93 MiB per connection, 159 MiB per source prefix at 16 connections, and **1.14 GiB at the 118 connections** the node admits (118 x 13 x 801 312 B = 1 229 212 608 B; 383.5 MiB if a stream held only its
  credit); the
  figures grow linearly with `--max-streams-per-connection` and `--max-incoming-connections`. Three writes can block, and each holds for a different time
  (sources in [ADR 0021 §2.14](../adr/0021-mailbox-write-permission.md#214-cost-per-write-on-the-node), "The three hold
  classes"): (a) the `multistream-select` reply of a negotiation, 10 s (`libp2p-swarm` 0.48.0 `SubstreamProtocol`), up to `V`
  streams; (b) the reply to an inbound `identify` stream, up to 60 s (`STREAM_TIMEOUT` of `libp2p-identify` 0.48.0), at most 10
  streams per connection; (c) the answer of a request stream that is answered before its request ends (a directory request whose
  first byte starts no request, answered `INVALID`; a mailbox request over the read budget, answered `INTERNAL`), up to the request
  timeout, 30 s by default and at most 120 s (`--request-timeout-secs` is validated to 1 to 120 at start). **Computed** from `H`, the classes and the credit the
  attacker must send per held stream (`W` = 262 144 B): a stream held `T` seconds holds `T x f` bytes per byte per second sent,
  60 x 3.06 = **about 184** for (b), about 92 for (c) at 30 s, about 31 for (a); the rate that keeps the ceiling, with 10 streams of (b) and 3 of (c) per connection, is 118 x (10 x `W` / 60 s + 3 x `W` / 30 s) = 8 248 798 B/s, **about 8.2 MB/s (66 Mbit/s)**, so every attacker that reaches that rate holds the whole ceiling, 1.14 GiB. On a node that serves objects 4 of the streams of (b) can be bulk streams, which live longer: a peer that reads one block every 30 s holds a bulk stream for up to 8 minutes with a request of 16 blocks, so holding the 1.14 GiB needs about 6.4 MB/s and not 8.2, and never less than 6.2 however long the streams live (computed). Beside the windows, the vendored
  `yamux` reads the body of one data frame per connection, up to 1 MiB, before it checks the stream window: 118 MiB at 118 connections, a term of its own in the sum. **The terms of ADR 0021 §2.14 sum to
  1.74 GiB (1.81 GiB with the 64 MiB baseline of the measurement tests; 1.80 and 1.86 GiB with a QUIC listener on), under 2 GiB:** the system, the connections in their handshake, the `--peer` connections the node dials, the certificate each connection keeps (at most 64 KiB) and the node's bounded tables
  are outside that sum (ADR 0021 §2.14), so a 2 GiB host with QUIC off leaves about 198 MiB for them (the host the defaults are sized
  for, not measured) and with QUIC on about 145 MiB, too little. The stores of 3 private networks add 98 MiB of page caches and 35 MiB of members in memory: 1.94 GiB with the baseline, about 64 MiB left (12 MiB with QUIC on), too little; the guide gives the memory or the limits (ADR 0021 §2.14). A node that stores large objects needs 33.75 MiB more to serve them, and 2.56 MiB more for each private network, so a 2 GiB host with QUIC off leaves about 164 MiB and not 198, and about 152 MiB while it pulls an object, which takes 12 MiB. The up to 8 connections that a pull dials are outside the sum like those to `--peer` nodes (computed).
  A host with less memory, or with QUIC on or private networks at 2 GiB, lowers `--max-incoming-connections` (guide, "Memory a node needs"). The memory is held beyond the
  two protocol budgets, so on such a host it is an availability effect (the node is killed for memory, or evicts its cache) and no
  data is exposed, stored or acknowledged. The cost of the attacker is the connections (the prefix and slot limits above) and the
  bandwidth. QUIC (off by default, until the distributed denial-of-service run work, before Gate M5) has the same stream limit and windows,
  and its bound is derived from `quinn-proto` 0.11.19 and `libp2p-quic` 0.14.0: at most `2.5 x 256 KiB` plus chunk metadata per
  stream (`H_q` = 917 632 B, 1.15 times `H`), `V x 256 KiB` of buffered bytes per connection and `V x H_q` of memory (1.31 GiB at 118 connections), ADR 0021 §2.14, "QUIC bound".
- *Residual, transport receive windows of the client connection (stated bound; client side of the residual above):* the attacker
  is a node the client dialed (the client listens nowhere), which opens streams to it and sends on each while the client cannot
  read them because its own write on the stream is blocked. The client connection is bounded by `Vc` = 3 streams (its two request
  streams and its notify stream; the node opens none) and a connection window of 3 x 256 KiB = 768 KiB, on `yamux`
  and on QUIC from one builder (`pigeon_net::transport::TransportWindows::CLIENT`, ADR 0021 §2.14, "The client connection").
  **Computed:** per TCP connection `Vc x H + 1 MiB` of frame body = 2 403 936 + 1 048 576 = **3 452 512 B (3.29 MiB)**, against
  512 x `H` + 1 MiB = 411 320 320 B (392.3 MiB) at the library default of 512 streams; per QUIC connection `Vc x H_q` = **2 752 896 B (2.63 MiB)**,
  against 256 streams and 15 MB at the QUIC default. A stream is held for the life of the connection, polled or not (`libp2p` drives each connection in a task of its own): 10 s for the streams the node
  opens (class (a), the client answers `na`), 40 s for a request, and until it ends for the notify stream. The term is linear in the connections the client holds: a
  `Receiver` holds three (mailbox, intro queue, directory), the handle holds at most `MAX_NETWORKS` = 64, and the one running command
  adds at most three (the add of a contact asks the nodes of its card at the same time: a card names at most `MAX_CARD_NODES` = 4, and
  the first of two or more, which holds the mailbox, is not asked; every other command holds at most two, a directory connection kept
  while a class N connection opens), the re-check of the own list one for each
  network, side by side and at most `MAX_NETWORKS` at once, and a linking offer that waits for its user one, so 64 x 3 + 3 + 64 + 1 =
  **260 connections hold at most 897 653 120 B (856.1 MiB) on TCP and 715 752 960 B (682.6 MiB) on QUIC**, and 872.3 MiB and 698.8 MiB
  with the certificate of the node that each connection keeps (at most 64 KiB). The connections of the own nodes reach that ceiling only if the user's
  own nodes are hostile; the contact nodes are per command and hold three at a time. A node that fills the three streams starves the
  client's request (a typed transport error, never retried by the SDK): availability against a node the client chose, which can refuse
  the request anyway. Every later client transport (the relay circuit, the web transports) takes the same builder.
  *The held page.* Beside these windows the client keeps the answer to a read of its own mailbox or intro queue that came while the
  program did not wait for it, until the next poll of that source: at most one page for each source, 1 052 672 B, so 2 105 344 B for a
  `Receiver` and 134 742 016 B (128.5 MiB) for 64 of them (computed; ADR 0021 §2.14, "A read that outlives its call"). It holds
  sealed blobs and no key.
  *The held work.* On a slow line the work that a received message sets off waits for its answers over several calls (ADR 0021 §2.6.2,
  "The work after an open"). A grant that waits for the list of its giver carries a write key of another device, which then lies in the
  memory of the client behind the work of the messages before it (64 at most) and for 120 s after its own turn began at most, where it
  was there for one receive before. Who reads that memory reads
  the write keys that are already kept too, so it gives such an attacker nothing new; the key is never copied, logged or written before
  the list confirmed the giver, and it is wiped when it is dropped. An answer that waits is a sealed blob.
  *The wait for the intro queue.* With split roles the intro queue is at the node of another operator, and one that answers nothing can
  delay a message of the own mailbox: by 105 s at most, by 130 s when a read of the mailbox takes over 45 s, and by 60 s more, once, when the program drops a call of over 30 s before its time is over (three calls more in a program that pauses between them), and only after a read of the mailbox for news that took over 15 s, or when news
  kept a read of the queue from its end for 60 s. A program that looks at its inbox with pauses of a minute and more reads the mailbox in
  the third call at the latest. The message stays at its node meanwhile (ADR 0021 §2.14, "A read that outlives its call").
- *Residual, a line too slow for a full page (stated bound):* a read has 30 s for each of its two requests. A line under 0.28 Mbit/s with no
  delay, or under 0.31 to 0.40 Mbit/s at a round trip of 1.5 s (computed), never gets a full page of 1 MiB, and a contact who may write
  to the mailbox can make the page full. **Bound:** the messages stay at the node until they expire, the app shows the node as not
  reached, and at the sender a text ends as failed, so both persons are told; nothing is confirmed that was not read. *Closes it:* the
  page size of milestone M2.7, when an answer of the node has at most 64 KiB, which is less than one stream window.
- *Closes it:* the distributed denial-of-service run work, before Gate M5, measures the eight-prefix case against its row bound (the mailbox read
  budget and the directory read budget alike); raising the default read budget, a per-prefix share of it or a reservation that
  grows with the bytes read would narrow it and are decided with that run. The transport-window residual is
  measured and its connection count lowered by the same run (the distributed denial-of-service run work, before Gate M5; a deployment of a host under 2 GiB lowers
  `--max-incoming-connections` and the stream cap in the meantime); the directory bytes are bounded by the two directory budgets. Replica `Put`s between configured nodes are not exempt from the stream cap or
  a budget: one that is refused is refused visibly and never acknowledged, and the sender repeats it.

**Notify streams (ADR 0036; built).**

- *Attacker:* a client that holds a notify stream keeps its connection and a node task, so a holder that never lets go
  takes the slots that a client that polls would free at the idle timeout. An attacker with registered mailboxes in
  eight IPv6 /48s in at least three /32s (8 streams per /48, 29 per /32 at the defaults: 7 x 8 = 56 and 2 x 29 = 58 are below 59, computed), or in eight IPv4 addresses, can hold every notify slot of a node (with 1, 2 or 3 private networks the node has 51, 43 or 35 of them, half of its public slots, and 7, 6 or 5 addresses hold them, computed): the stream needs a mailbox registered on that node and a proof
  of its key, and the attacker must answer every frame within 60 s or the node closes the stream. Clients refused
  with status `0x02` poll as before, so no message is lost or delayed beyond the poll. Each notify stream adds one
  stream to the connection, so `V` becomes `2 x` the stream cap `+ 5` (13 at the default) and the receive windows of
  the "Residual, transport receive windows" below grow by one stream per connection (97.8 MiB on TCP and 112.0 MiB on QUIC at 128 connections, computed: 128 x 801 312 B and 128 x 917 632 B), which the 118 connections of the defaults absorb (below).
- *Bound today* (the node side and the client side built): one notify stream per connection and per mailbox (a newer one replaces
  the older), `max(1, floor(s / 2))` accepted streams per source prefix for the prefix share `s` (8 at the default of 16), held at its /48 as well and, for a native IPv6 source, at most `min(4 x 8, floor(59 / 2))` = 29 at its /32, half
  the established connections per node (`--max-notify-streams`, 59 at the default), a subscribe of a fixed length (96 bytes for the
  mailbox, 97 for the intro queue), one unanswered one-byte frame per stream at a time and at most one client byte per node frame
  ([ADR 0036 rules 3 to 6](../adr/0036-mailbox-new-message-notice.md#22-the-rules)); a read after a notice keeps the 500 ms floor. Streams that did not pass the proof hold no
  notify slot. **The transport term does not grow at the defaults:** the default of `--max-incoming-connections` falls from 128 to 118,
  so the streams held in windows are `118 x 13 = 1 534`, no more than `128 x 12 = 1 536` (TCP 1 229 212 608 B against
  1 230 815 232 B, QUIC 1 407 647 488 B against 1 409 482 752 B, computed), and the room of a 2 GiB host stays as stated below. The numbers of the residuals of this section that name 128 are restated above (the eight-prefix read-budget residual falls to
  `118 x 4 x 262 312 B` = 123 811 264 B, below the read budget). The client connection bound of "Residual, transport receive windows
  of the client connection" below becomes, with `Vc` = 3 by the same formula, `3 x 801 312 B + 1 MiB` = 3 452 512 B (3.29 MiB) per TCP connection and `3 x 917 632 B` = 2 752 896 B (2.63 MiB) per QUIC connection, and at its 260 connections 897 653 120 B (856.1 MiB) on TCP and 715 752 960 B (682.6 MiB) on QUIC (computed), reached only if the user's own nodes are hostile.
- *Not protected, not a residual:* a notice makes the arrival time of a blob exact to an observer of the reader's connection; this is
  inside the global-observer exclusion ("Not protected in v1" in section 2.1).
- *Closes it:* the distributed denial-of-service run work, before Gate M5, measures the held-connection cases together with
  the residuals above; the half share of the connection and prefix slots is the narrowing until then.

**Intro queue flood.**

- *Attacker:* anyone who knows an account can ask for intro tickets and write first messages to its devices. An
  attacker with many source prefixes can use up a device's per-target intro limit (for up to an hour), fill its intro
  queue (each source prefix holds a quarter of a queue plus 256 KiB per node restart, so without a restart a fill takes at
  least 4 source prefixes and after 3 restarts one prefix is enough; it lasts until the device confirms the blobs or they
  expire), or fill the node's intro storage budget, for example through queues of devices of
  its own that never read, so that real strangers, and contacts that lost their write key and fall back to this path,
  cannot reach any device through that node. That fill lasts at most 30 days per blob, the intro expiry, and needs at
  least 60 source prefixes at the default quota without a restart (each holds at most 1/64 of the budget over all queues and a quarter of one queue; the linking reserve is excluded and takes 4), and `ceil(60 MiB / (1 MiB + R x 256 KiB))` after `R` restarts within 30 days; a node restart empties the in-memory prefix tables: the blobs it restores count as one unknown-source share that scales every allowance down, never below 256 KiB, so a prefix gains at most 256 KiB per restart, node-wide and in one queue (ADR 0021 §2.7.1 and section 4);
  keeping it full needs steady writing within the limits below. The node
  cannot refuse a blocked sender on this path without learning who the sender is, which sealed sender will hide.
  A node that is killed for memory is started again, and a start is a restart for the count above; at the defaults the terms of
  ADR 0021 §2.14 sum to under 2 GiB (ADR 0021 §2.14, "The terms above fit a 2 GiB host with QUIC off"), so a peer cannot cause that
  restart on a host whose memory covers that sum and what it leaves out (2 GiB with QUIC off and no private network; not measured until the distributed denial-of-service
  run work, before Gate M5), and on a smaller host, or with QUIC on or private networks at 2 GiB, an operator lowers `--max-incoming-connections` (guide, "Memory a
  node needs")
  ([ADR 0021 §2.7.1](../adr/0021-mailbox-write-permission.md#271-a-strangers-first-message-the-intro-queue-values-and-rules), section 4).
  **Restated 2026-12-18 (the text above stays as signed):** a native IPv6 source is also counted at its `/48` and `/32`,
  so rotating the `/56` prefixes of one `/48` takes one `/48`'s share: a `/48` holds 1/64 of the budget over all queues
  and a quarter of one queue, a `/32` 1/16 of the budget (4 MiB at the defaults) and half of one queue, and in the linking
  reserve a `/32` holds at most half of it. At the default quota a fill of the budget needs at least 60 distinct `/48`s in
  at least 15 distinct `/32`s without a restart (`ceil(60 MiB / (4 MiB + R x 1 MiB))` `/32`s after `R` restarts), a fill of one
  queue at least 4 `/48`s in at least 2 `/32`s, and a fill of the 4 MiB linking reserve at least 4 `/48`s in at least 2 `/32`s
  (16 `/48`s after a restart with `U` of 768 KiB or more); in one queue a `/32` holds half of it and gains 512 KiB of it per restart, so after one restart one `/32` (two `/48`s) can hold a whole queue; a source with one level (IPv4 or folded) is counted at its base
  prefix alone. Computed from the defaults, not measured on a node (ADR 0021 §2.7.1, "Levels of the source", and section 4).
- *Bound today:* one blob per single-use ticket, and only `ReserveIntro` makes tickets; tickets only within 10 per hour
  with a burst of 5 per requester prefix and per target device, 200 per hour per target device, and 100 per hour with a burst of 20 per requester prefix over all targets; a
  queue cap of `max_blobs_per_mailbox` blobs and `max(1/64 of the intro budget, 1 MiB)` in bytes, of which one source prefix may hold a quarter in blobs and in bytes (a node restart gives it another 256 KiB and another quarter of the blob cap in that queue, ADR 0021 section 4); a share of 1/64 of the budget per source prefix over all queues, released only on confirm or expiry (never on read) and kept in node memory only, never the prefix on disk; a storage budget for intro blobs
  that is separate from the mailbox quota, one sixteenth of the network quota by default, a validated node setting;
  unread intro blobs expire after 30 days (contact mailboxes keep
  no time-based expiry); and a linking reserve inside the budget (1/16 by default) that strangers' queues cannot consume, so the flood
  does not block linking a device; at most 2 live temporary linking bundles per source prefix per node. Contacts that hold a valid write key are not
  affected in storage: their writes draw on the mailbox quota, which intro writes never touch. They still share the
  node-wide connection limits with everyone (the handshake pool and the connection totals above). A sender whose first
  messages find no ticket or no room keeps them queued for at most the age limit (7 days) and shows them as waiting; once
  the contact has granted it a mailbox they go there and need no ticket (ADR 0021 §2.6.2, rules 9 and 10).
- *Closes it:* the source-group limits are built and raise the cost to whole allocations (the restatement of 2026-12-18 above
  holds the numbers); the remainder is measured by the distributed denial-of-service run work, before Gate M5. The user's client drops what it does not want.

**QUIC Initial flood.**

- *Attacker:* the node pays the key exchange and the signature of a QUIC handshake before the gate and its limits per
  address see it. A spoofed address gets no handshake: the node answers its Initial with one Retry packet and does nothing
  more. What is left is a flood from real addresses. Nothing in the node bounds what it costs the processor, which every
  network of the process shares; the firewall rule of the host does, for each address
  ([ADR 0003 §3.3.1](../adr/0003-private-network-transport.md#331-denial-of-service-on-quic);
  [threat model §3.1](#31-risks-and-points-to-verify)).
- *Bound today:* in a private network there is no QUIC: it is off by default there, and the per-network switch
  is not built yet, and is not offered before its precondition is met (below). TCP with `pnet` has no such
  path. The public network's default surface has no QUIC port: the node listens on TCP only unless its
  owner passes a QUIC address to `--listen`. For an owner who does, four limits are built, and what they leave is the
  stated residual "Residual, QUIC listener turned on by its owner" at the end of this section, quoted there verbatim:
  - address validation (Retry), always on: a source that has not shown that it receives at its address takes no handshake
    slot and no share, of its own or of the address that it claims
    ([ADR 0009 §2.5, row c](../adr/0009-data-plane.md#25-required-work-in-order-the-conditions-of-the-s7-verdict));
  - the firewall rule of [the node guide, "QUIC listener"](../guide/node.md#quic-listener), which the owner loads on the
    host: 50 Initials a second with a burst of 100 from one IPv4 address or IPv6 `/56`, and no
    fragments (a host that tracks connections puts them together first, and the whole packet then meets the limit).
    The listener does not ask the kernel to merge packets, so the rule sees each one from another machine; what a sender
    on the same machine can do is "Residual, a sender on the same machine passes the firewall rule for QUIC" below;
  - at most 256 attempts that wait for the node to take them up (`--max-waiting-quic-incoming`);
  - 256 handshake slots of QUIC alone (`--max-pending-quic-incoming`), 8 for each source, counted apart from TCP. A QUIC
    connection counts against the connection share of its address only when its handshake is done.

  On a host that tracks connections (one that runs Docker does) a flood also adds entries to the table of the kernel, and
  a full table drops new TCP connections before the node sees them: the table must have room
  ([the node guide, "QUIC listener"](../guide/node.md#quic-listener)).
- *Closes it:* the distributed denial-of-service run, before Gate M5. None of the four limits stops a flood from many real
  addresses: that run measures it and decides on a host rule, and QUIC stays off by default until then. The precondition
  of the per-network switch of private networks is met, for senders on other machines
  ([ADR 0003 §3.6](../adr/0003-private-network-transport.md#36-per-network-policy-switch-and-its-default)).

**A publish dropped at the job bound.**

- *Attacker:* anyone who fills the publish class of directory jobs. A publish can be dropped at the job bound with room in the queue (residual R2); a dropped revocation stays pending until retried (R1). R1 and R2 were accepted on 2026-11-04; an update of an identity document is verified received-first, so no residual remains for a forged classical signature.
- *Bound today, closes it, pins:* rows R1 and R2 of [ADR 0014 §6](../adr/0014-identity-record-transport.md#6-residual-risks) hold the bound, the pins and the closers; the values are in the [node guide](../guide/node.md).

**Forwarding for other nodes filled up (off unless the operator turns it on).**

- *Attacker:* with 8 IPv4 addresses (or 8 IPv6 /48s in 2 /32s) and 4 nodes of his own, somebody fills the 16 public
  forwarded paths of a node and keeps them with almost no traffic, at every forwarder at once; with 8 prefixes he uses
  up the 10 GiB that it forwards in a day. With 3 addresses and 5 `PeerId`s that hold a valid node proof, or with 6
  addresses and stalled handshakes, he takes the 9 forwarded paths that a node behind a router has for strangers, so
  the nodes that need a forwarder get nothing from it. In a private network the same holds for every node that lists
  peers, reachable or not: with 8 of them, 3 addresses and 12 `PeerId`s take its 24 paths for strangers. Computed from
  the values of [ADR 0040 §3](../adr/0040-member-node-forwarding.md#3-values), not measured.
- *Bound today:* the switch is off by default, a path ends after 10 minutes, and the forwarder gives 2 MiB of buffers,
  at most 28 places among the pending bulk streams and 10 GiB a day to it, 20 GiB in the worst 24 h. A node that takes
  forwarded paths keeps one on each link for the listed peers. The same 8
  addresses can hold all 118 connection slots of a node today, so this adds no cheaper attack. Direct connections,
  mailboxes and the directory go on, and another holder can serve the object. Availability only.
- *Closes it:* placement (milestone M2.5), which never picks a holder that it cannot reach directly, so no object
  depends on a node behind a router. On a private network the membership gate (milestone M3), because only members can
  ask. On the public network the distributed denial-of-service run work, before Gate M5, which measures it before the
  default can change.

**The bytes of a day for stored objects used up (only on a node whose owner set a store cap).**

- *Attacker:* somebody who knows the root of one object that the node holds, with 8 IPv4 addresses, or 8 IPv6 /48s in 2
  /32s, and 8 `PeerId`s that hold a valid node proof. He fetches that object again and again and uses up the 64 GiB that a
  network of the node serves in a day. He does not have to receive them: a block is paid before it is read, so he can ask and
  hang up, and 262 144 requests of 42 bytes, about 11 MB, are enough with blocks of 256 KiB. Strangers then get "busy". Without a root that the node holds he gets no byte: he can
  only use up his own shares, with 131 072 lookups at once for one prefix and then 1.5 a second.
- *Bound today:* one prefix and one `PeerId` get 8 GiB at once and then 0.8 Mbit/s; 8 of each get 64 GiB and then
  6.4 Mbit/s; the network gives at most 128 GiB in the worst 24 h. The peers that the owner lists keep 8 GiB that no stranger
  gets, other holders of the object serve on, and mailboxes and the directory do not use these bytes. Every limit is checked
  before the object is looked up ([ADR 0009 §2.10](../adr/0009-data-plane.md#210-objects-of-a-node)). Availability and
  upload cost only (MEDIUM). Computed from the defaults, not measured.
- *Closes it:* the distributed denial-of-service run work, before Gate M5, which measures it; and placement (milestone
  M2.5), which gives each object other holders.

**The connections of a pull (only on a node whose owner set a store cap).**

A node dials for a pull only when its owner ordered one on the host, and only the addresses of that order. No peer can
start a pull, name an address or change one: an order is a row in the data directory, and no request of a peer writes it.

- *How many:* one pull runs at a time, and an order names 1 to 8 nodes, so a pull has at most 8 dials at a time, one for
  each node that no direct connection leads to. It dials for the manifest, and once more before the blocks. On the public
  network the 1 to 8 addresses of an order can name relays instead: each relay that has no connection is dialed, one after
  the other for one node and at most 3 for it, and one that does not answer is not dialed again by that pull. One circuit to
  each such node goes through a relay for hole punching, and then none to it for 10 minutes. A pull through a forwarder on a
  private network dials nobody but the node of the order. They take no
  slot of an incoming connection at this node, and one at the node that is dialed, inside its limits. Nothing keeps them
  open for the pull on the public network: an idle one closes after `--idle-timeout-secs`, 60 s by default.
- *To whom:* each address names the `PeerId` that must answer. A direct address is dialed as
  the owner wrote it, also one in the local network: the dial filter is for addresses that somebody else wrote. The address
  of a relay passes that filter, because the owner has it from the node behind the relay. On a private
  network only the nodes of `--private-peer` are dialed. An owner who takes an address from somebody else lets that person
  choose whom the node dials, as with `--peer`.
- *What the dialed nodes learn:* the address and the `PeerId` of this node, and the object root. Every node of the order
  that can be reached learns them at once, because all are asked for the manifest at the same time, also those that do not
  hold the object. A relay or a member that is asked for a path, up to 3 or up to 8 for each node of the order, learns
  the address and the `PeerId` of this node and which node it wants data from, not which object (section 2.1). The
  node at the far end learns the `PeerId` of this one. A node that is asked for blocks learns which ones
  ([ADR 0009 §2.9](../adr/0009-data-plane.md#29-the-block-protocol-request-answer-and-download)).
- *What they can do:* answer slowly or not at all. A node that stalls keeps the pull from no other node of the order: each
  has its own tries for the manifest, and the search for it ends after 120 seconds. A node that gives just enough blocks
  holds the one place for a pull, and up to 16 orders wait behind it, until the owner removes the order. A wrong block is
  refused, and its node is left out. Availability only. *Closes it:* inherent: the owner picks the nodes, and
  `object remove` ends the pull within a second.
- *The start of a node:* such a connection counts like one to a `--peer` node. While it is open and its node is
  proven, no new round of the cache or the invitation starts, and it writes nothing into the peer cache.
- *A relay for this node:* a node that nobody can reach may ask the node that it pulls from for a place, when that one is
  a relay ("The circuit relay", below), because it opened the connection itself. The connection then stays open as long as
  the place, and that relay learns and can do what every relay can.

**The circuit relay (off unless the operator turns it on).**

A node with `--relay-server true` keeps places for nodes that nobody can reach, 32 by default, and passes signalling to
them, 16 circuits at a time. Each place holds one of the incoming connections of the node. One peer gets one place, one
source prefix 4 places and 2 circuits, one target 2 circuits, one source prefix 1 circuit to one target; an IPv6 `/32`
gets four times the share of a prefix and at most half of the total. Only a peer on a direct connection that proved its
node key and its proof of work gets any of this. A circuit ends after 30 seconds or 64 KiB, both directions together,
whichever comes first, and the requests of each prefix have a rate. The relay opens at most 2 streams to one target, so
the stream limit of a connection does not change. A guest that asks on a new connection keeps its one place there, if
its new address has room for it, and the relay closes the older connection. A private network has no relay.

A node asks for a place when it neither listens on a public IPv4 address, nor has one named by its operator, nor runs a
relay itself. It asks at most 3 relays by default, 8 at most, only over a connection that it opened itself, so nobody
becomes its relay by connecting to it, and only relays in different address groups (an IPv4 `/16`, an IPv6 `/32`). The
peers that its operator lists come first. A relay that refused is asked again after 5 minutes. One that ends the
connection, with or without an answer, is asked once on the next connection that the node opens to it, never sooner than
the redial interval. Relay streams use places that the same node could use for bulk streams, two for a reservation and
one for each circuit that it opens. The node takes them before the stream opens and keeps the one of a circuit for 60
seconds after its dial failed, as long as the stream can wait for an answer, so they add nothing to the stream limit of
a connection, with one exception. When the connection to the relay closes just before the stream of a circuit opens, the
circuit runs on another open connection to the same relay, if there is one, and holds no place there. That is at most 2
streams, because the node opens at most 2 circuits at a time through one relay, for at most 60 seconds, and the most it
can end is that connection to that relay. A listed peer behind a relay gets one circuit, and the next one 10 minutes
after that ended without a direct connection.

The node at the end of a circuit does not trust the relay to keep these limits. It takes a connection only from a relay
at which it holds a place, at most 8 from one relay without a pause and then 12 a minute, because each costs it a
security handshake. No circuit takes a share of a source prefix at the node that it reaches, because the address of the
relay is not the address of the peer; such connections have caps of their own, 2 for each relay and 6 in all, and a node
that dials through a relay has 4 more. One peer has one. A connection through a relay lasts 30 seconds and at most
128 KiB, both directions together, and holds at most 6 streams, and the node that it reaches counts this itself. On it a
node offers and accepts only the proof exchange, `identify` and hole punching, which only the node that was asked opens,
and refuses every other protocol in both directions.
Without a valid proof of work it ends at the deadline of the proof, 5 seconds by default, and it never counts as the
connection of a client.

- **Residual RL1, the places of a relay can be filled.** *Attacker:* somebody with 8 IPv4 addresses and 32 node keys
  with a valid proof of work, about 10 minutes of one processor core (computed). New nodes behind routers then get no
  place at this relay. One key at the source prefix of such a node is enough to use up the share and the rate of that
  prefix. *Bound today:* the relay is off by default; the places of the relay are at most half of its connections; who
  has a place keeps it for as long as its connection lives, because a renewal is not counted in the rate; other relays
  are not touched. Availability only. *Closes it:* the distributed denial-of-service run of milestone M5, before the
  default can change.
- **Residual RL2, the circuits to one node can be held.** *Attacker:* 2 IPv4 addresses with one proven key each keep
  both circuits to a target busy at each of its relays. *Bound today:* nobody new can signal to that target; its open
  connections go on, because they need no circuit. *Closes it:* the same run of milestone M5.
- **Residual RL3, hostile relays cut a node off.** *Attacker:* whoever runs all relays that a node picked. *Bound
  today:* the node picks only relays that it dialed itself, in different address groups; reading or changing its traffic
  stays impossible. *Closes it:* the discovery work of milestone M2.4, which gives a node peers from more than one
  source.

**Hole punching.** Through a relay two nodes agree to connect to each other at the same moment, over TCP only. The node
that was asked takes part in 8 such requests at once and then in 6 a minute, over all its relays; each one names at most
4 addresses and is tried 3 times, 5 seconds each. The requests are one share for all peers, so one of them can use it up
and the others get no direct connection for that time. The connection counts against the total, the reserve and the
shares of each source prefix of the node that was asked, and closes after 5 seconds without a valid proof. The relayed
connection ends as soon as there is a result.

- **Residual HP1, a node can be made to knock at a third party.** *Attacker:* somebody with a node key and a valid
  proof. *Bound today:* at the node that was asked, at most 32 addresses at once and then 24 a minute, each dialed up to
  3 times, and the operating system repeats an unanswered TCP opening within the 5 seconds of a try. It sends nothing the
  attacker chose. The node that asked dials only for a peer that its operator listed behind a relay, at most 4 addresses
  up to 3 times for each relayed connection, and sends its own TLS greeting where somebody answers. Such a peer can
  repeat that without the pause of 10 minutes when it also connects directly each time. *Closes it:* the distributed
  denial-of-service run of milestone M5, which measures it before the numbers can grow.

**Stated residuals of the node limits, as accepted or stated.**

Each bullet below is the text of the node rules ([ADR 0021 §2.0](../adr/0021-mailbox-write-permission.md#20-the-node-and-its-mailboxes-the-head-rules)) in the words in which it was accepted or stated; the sections above restate the same residuals by attacker. The bullets name planned work by older short names. On the rest of this page the same work is named: the handshake-timeout and slot-reserve work, the per-IPv6-prefix connection cap work ("the IPv6 grouping card"), the source-group limits work ("the IPv6 grouping card of the intro and `Register` limiters"), the QUIC patch work and the host rule on QUIC Initials (the "Retry hardening card" of the bullets), each before Gate M2; the distributed denial-of-service run work ("the distributed DoS run"), before Gate M5; and the data-plane benchmark work, which only measures.

- **Residual, kept request buckets (accepted 2026-11-04):** an attacker who holds the kept-bucket store at its total makes every source prefix that has no kept bucket start with an empty bucket, with no burst. Accepted residual, verbatim: "first request within 100 ms dropped unanswered, then full rate; prefixes with a parked bucket, open connections and --peer unaffected; once withheld, parking costs handshakes only, no requests; handshake rate a node takes is unmeasured in the repo". The empty bucket earns requests at the request rate like any other (`a_connection_started_empty_earns_at_the_configured_rate`) until it would have been full, which is 2 s at the defaults. At the defaults (total 65536, prefix share 16, burst 20), 4097 distinct source prefixes are the first that make the store drop a bucket (65536 / 16 + 1), and keeping the store at its total takes 32768 handshakes a second (65536 x 10 / 20), because a kept bucket is full again after at most burst / rate = 2 s. These numbers are computed from the defaults, not measured on a node. Once the store is full, a connection that opens empty keeps an empty bucket for 2 s without sending a request, so holding the store costs handshakes and prefixes, not requests. Each kept bucket costs about 0.55 KiB of memory in the worst case (one bucket per prefix; computed from the standard library layouts, not measured): about 35 MiB at the default 65536 and about 140 MiB at the ceiling 262144. A restart clears them. A large IPv6 allocation gives the prefixes in plenty; that is the existing prefix-scarcity class (this section, "IPv6 grouping"), which this setting does not close.
  **Restated 2026-12-18 (the accepted text above stays as signed):** a native IPv6 source's bucket is also kept at its `/48` (at most the prefix share, 16) and its `/32` (at most `min(4 x 16, floor(65536 / 2))` = 64), and a drop at one of those caps withholds the burst from that `/48` or `/32` alone, so the 4097 source prefixes of the figure above no longer need to be distinct allocations: the first drop at the total takes at least 1025 distinct `/32` allocations (65536 / 64 + 1; computed from the defaults, not measured), where one `/48` rotating its `/56` prefixes holds 16 buckets and no more, and the 32768 handshakes a second that keep the store at its total are unchanged. One `/48` that closes 17 connections with partly spent buckets makes its own new connections open empty for up to 2 s and no other source's. Pinned by `forty_base_prefixes_of_one_site_keep_one_site_share_of_buckets_and_serve_17_bursts`, `a_site_that_is_not_the_drained_one_is_served_in_full_and_the_drained_one_opens_empty` and `a_hundred_sites_of_one_allocation_keep_64_buckets_and_serve_65_bursts` (`crates/node/src/request_limiter/tests.rs`).
- **Residual, `Register` prefix table at its cap (stated residual, accepted 2026-11-11):** the `Register` rate of a source prefix (burst 64, 60 an hour; decision row "Mailbox request jobs and the `Register` rate" of ADR 0021 section 10) is kept in a table of at most `--max-parked-request-buckets` entries (default **65536**); a bucket that is full again is dropped, and dropping is no reset (the rule of the kept request buckets above). Two phases at the defaults, computed and not measured on a node. *Reaching the cap:* 65536 distinct source prefixes each send one admitted, verified `Register` (about 65536 signature checks in all). *Holding it:* once an entry was dropped, a refused `Register` from a prefix without an entry makes an empty entry that is full again only after burst / rate = 64 minutes, so the attacker keeps the table full with about 65536 / 3840 = 17 unverified `Register` requests and 17 handshakes a second from 65536 distinct prefixes: 65536 IPv4 addresses on a node that does not listen on IPv6 (the M1 default), or a `/40` of `/56` prefixes on a node whose owner adds an IPv6 listen. *Effect:* every prefix without an entry, the legitimate ones whose entries were evicted included, opens empty, so its first `Register` waits up to 60 s and a linking device in `N` networks needs `N` minutes; prefixes that keep an entry are unaffected, and a restart clears the table. Memory is about 0.25 KiB an entry, about 16 MiB at the default (computed from the layouts of the standard library, not measured). **Operator lever:** a larger `--max-parked-request-buckets` (at most 262144, about 64 MiB) raises the cost of holding the table; it does not remove it. **Closers:** the IPv6 grouping card of the intro and `Register` limiters (slice M2.1, Gate M2: IPv6 grouping above the `/56` narrows the prefixes an attacker gets on IPv6) and the distributed DoS run card (milestone M5, Gate M5: the distributed DoS run measures the handshake rate a node takes and opens a fix card if the bound is worse). It is a second instance of the prefix-scarcity class (this section, "IPv6 grouping") that the residual above names; no card ends that class. **Restated 2026-12-18 (the accepted text above stays as signed):** the rate of a native IPv6 source is also kept at its `/48` (burst 64, 60 an hour) and its `/32` (256 and 240 an hour), each table at most the size of the base table, so *reaching the cap* by admitted, verified `Register` requests takes at least 256 distinct `/32` allocations in one burst (65536 / 256; at least 1024 `/48`s in all, 65536 / 64) instead of 65536 prefixes, or one allocation for 273 hours (65536 / 240); computed from the defaults, not measured. *Holding it* is not narrowed: a refused request from a new `/56` prefix of a table at its cap still makes an empty base entry, and the 256 `/56` prefixes of one `/48` give 256 of them, so one `/32` of 65536 `/48`s that keeps the base table full with about 17 requests a second is the case this restatement leaves open; its closer is the card "Security: distributed DoS run against Docker nodes and the operator host-rule guide (threat-model 2.9 remainders)" of milestone M5 (Gate M5), which measures it and opens a fix card if the bound is worse. Pinned by `forty_base_prefixes_of_one_site_drain_one_site_share_and_another_site_is_served`, `the_site_and_allocation_levels_refuse_exactly_the_level_rule_numbers_at_the_defaults` and `each_group_table_holds_at_most_the_cap_and_a_new_group_key_at_it_opens_empty` (`crates/node/src/registry/rate/tests.rs`). **Pins:** `the_table_never_passes_its_cap_and_drops_the_entry_that_is_full_again_first`, `a_prefix_without_an_entry_opens_empty_while_a_dropped_entry_is_withheld`, `a_dropped_entry_is_not_a_reset`, `a_prefix_that_keeps_its_entry_is_not_affected_by_the_table_being_held_full` and `a_restart_clears_the_table` (`crates/node/src/registry/rate/tests.rs`).
  - **Open admission, the commits of one mailbox (stated residual, accepted 2026-11-12):** Another instance in the same row (open admission only): with t_c the accepted Register commit time of ADR 0021 section 2.14.1 (1.77 ms on the named machine), the Register class serves at most C = 1 / t_c commits a second (about 565). N attacker-held mailboxes behind P source prefixes force at most min(N x MAILBOX_COMMITS_PER_HOUR, P x registers-per-hour-per-prefix) commits an hour sustained and at most min(N x MAILBOX_COMMIT_BURST, P x register-burst-per-prefix) in one burst window. Sustained saturation needs N >= C x 3600 / 60 and P >= C x 3600 / 60 (each about 33 900 at the conservative t_c of ADR 0021 section 2.14.1), so max_total_bytes >= N x MIN_MAILBOX_BYTES (about 33 GiB). At the defaults (1 GiB, so N <= 1 024) the sustained share is at most 1 024 x 60 / 3 600 = 17 commits a second (about 3 percent of C) and the burst window at most 1 024 x 16 x t_c (about 29 s), refilled in 16 min. A slower disk raises t_c and lowers every threshold in proportion. Same closers as the bullet above. **Pins:** `the_sqlite_registry_bounds_the_commits_of_one_mailbox_with_no_write_transaction` and `a_refusal_found_inside_the_write_transaction_charges_no_commit` (`crates/node/src/store/sqlite/registry/tests.rs`), `a_commit_rate_refusal_answers_quota_exceeded` (`crates/node/src/registration/tests.rs`).
- **Residual, half-open and established connections (accepted 2026-11-08, restated 2026-12-12 and 2026-12-27):** the 128 TCP handshake slots and the 118 established slots are shared by all sources, and a smaller share per prefix only changes how many addresses it takes, and addresses are cheap, so no proportional fix exists on TCP. Residual, verbatim: "128 TCP handshake slots, 8 per source prefix (IPv4 /32, IPv6 /56), a connection held in its handshake at most 5 s on TCP and on QUIC (`--handshake-timeout-secs`, 2 to 10): 16 IPv4 addresses opening about 26 TCP connections a second (128 / 5 = 25.6) refuse every new incoming TCP connection; QUIC handshakes, while a QUIC listener is on, have slots of their own (the residual of the QUIC listener); 8 IPv4 addresses with completed handshakes and one stream per connection per 60 s, no request needed, hold the 103 established slots that are not reserved for the `--peer` nodes (all 118 when `--peer` lists no node); a `--peer` node keeps a reserved slot at the established stage only: it still needs a handshake slot to dial in, and the node's own redial of its `--peer` list is not counted by the pending pool; with an IPv6 listener, off by default, an address that embeds an IPv4 address (6to4, Teredo, the NAT64 well-known prefix, IPv4-mapped) counts as that IPv4 address, so one IPv4 address does either, and a native IPv6 source is also capped per /48 and per /32: 16 IPv4 addresses, or 16 /48s in at least 4 /32s, fill the handshake pool, and 8 IPv4 addresses, or 8 /48s in at least 2 /32s, hold the established slots left for strangers (computed from the defaults); a host that receives the node's replies for a translation prefix (a 6to4 or Teredo relay, or a NAT64 translator, on the node's route to that prefix) can complete handshakes for any embedded IPv4 address, bounded only by the totals and the --peer reserve, the class of an on-path attacker, and without the fold it held as many /56s (6to4 and Teredo), so the fold does not widen it; open connections keep working, a client idle 60 s is refused at its next connect; limit numbers are the defaults, the time and request numbers are computed, not measured". In plain words: 16 IPv4 addresses, at almost no cost to them or to the node, keep nearly every new TCP connection out for as long as they go on. Measured on 2026-12-26 on the listener of a private network, not on the public one: 25.5 to 25.6 connections a second held 127 to 128 of the 128 slots, each for 5.0 s, and 514 of 516 connection attempts were refused, so a few still get in. The listener of a private network now keeps two slots for each address in its `--private-peer` list: in the same flood on 2026-12-27, 254 of 258 attempts from an address that is not listed were refused, and none of 204 from a listed one. The public listener keeps none, not even for its `--peer` list. A client that is idle for 60 s is closed (ADR 0018 section 3.1 item 4; ADR 0021 section 2.13.1: 2 connections per node at rest, at most 7) and is refused at its next connect while the slots are full. Closers, one set in every home of this row: the handshake timeout, the pending share and the reserve are built (ADR 0021 section 2.0, "Handshake pool and reserve"); the IPv6 caps (`/48`, `/32`) and the fold of 6to4, Teredo and NAT64 sources are built (ADR 0021 section 2.0, "IPv6 levels" and "Source prefix grouping"); for the listener of a private network, two handshake slots for each listed address are built (ADR 0021 section 2.0, "Handshake slots for the listed peers of a private network"), and a host that shares the address of a listed peer can hold the two slots of that address and no others; for the public listener, and for the nodes that a private network does not list, the distributed denial-of-service run of milestone M5, which measures both listeners and decides on a host rule. Pinned by `sixteen_addresses_of_eight_silent_tcp_connections_fill_the_handshake_pool_for_five_seconds`, `eight_addresses_of_at_most_sixteen_connections_hold_every_established_slot`, `with_fifteen_peers_listed_strangers_hold_103_slots_from_seven_addresses_and_a_configured_peer_still_gets_in`, `a_connection_with_no_stream_closes_at_the_idle_timeout_and_one_with_a_stream_does_not` , `one_ipv6_slash_48_is_256_source_prefixes_and_6to4_folds_to_its_ipv4_address` and `sixteen_ipv6_48s_in_four_32s_fill_the_handshake_pool_and_seven_in_two_32s_hold_the_stranger_slots_of_a_default_ledger` (`crates/node/tests/integration/half_open.rs`), and the fold and level tests of `crates/node/src/connection_gate/source_prefix.rs` and `crates/node/src/connection_gate/ledger/ipv6_tests.rs`.
- **Restatement of the half-open residual, 2026-12-11 (made when the handshake timeout, the pending share and the reserve for `--peer` nodes were built; the accepted text above is the restated one; the numbers are those of the defaults):** holding the handshake pool takes 128 / 5 = 25.6 connections a second from 16 prefixes of 8 handshakes each (12.8 from 8 prefixes of 16 before the timeout was 5 s on TCP and the pending share existed). Strangers need 7 prefixes of 16 to hold the 103 non-reserved established slots (118 less the reserve of 15, ceil(103 / 16) = 7; 8 with no reserve, ceil(118 / 16)), so holding the established slots takes no more addresses than before and half of the 16 that the handshake pool takes. It takes less traffic than the pool: about 2 streams a second (103 in 60 s, computed) against about 26 new TCP connections a second. The effect is availability only. A `--peer` node keeps a reserved slot, by the peer id its handshake authenticated, so a connection that authenticates another peer id does not use it; a `--peer` node that dials in still needs a handshake slot, so it cannot come in while the pending pool is full, and what keeps the link then is the node's own redial of its `--peer` list, which the pending pool does not count, when both nodes list each other. The effective reserve is `min(--peer-reserved-slots, distinct peer ids in --peer)`: with no `--peer` the strangers keep all 118 slots. Nothing else of the accepted text changes. Closer built: the IPv6 `/48` and `/32` caps with the fold of 6to4, Teredo and NAT64 sources, which cap connections above the IPv6 `/56`; the many addresses that take the slots left for other users stay for the distributed DoS run (milestone M5, Gate M5 depends: yes), which measures them and gives an operator host rule. Pinned by `the_handshake_slots_take_sixteen_source_prefixes_and_the_established_slots_eight` (`crates/node/src/config/connection_defaults_tests.rs`), `strangers_hold_the_established_slots_less_the_reserve_of_the_configured_peers` (`crates/node/src/connection_gate/ledger/reserve_tests.rs`), `eight_addresses_of_at_most_sixteen_connections_hold_every_established_slot`, `with_fifteen_peers_listed_strangers_hold_103_slots_from_seven_addresses_and_a_configured_peer_still_gets_in` and `a_connection_with_no_stream_closes_at_the_idle_timeout_and_one_with_a_stream_does_not` (`crates/node/tests/integration/half_open.rs`).
- **Residual, CPU of TCP handshakes (stated residual):** this holds for the public instance, and for a private network when the source has recorded traffic of that network: `pnet` is a stream cipher with no freshness and no integrity, so a recorded opening sent again passes it and reaches TLS without the key. A TCP source that is not spoofed records one opening of a TLS handshake, sends the same bytes on every connection and closes. It computes nothing, and each time the node pays an X25519 key generation and agreement, an ML-KEM-768 encapsulation and a P-256 signature. A source that finishes the handshake makes the node check its certificate three times: with the signature of the handshake, four signature checks under the certificate key (P-256 up to RSA-8192, as the peer picks) and three Ed25519 checks. The limits of the handshake pool (128 slots, 8 per source prefix, 5 s) bound how many handshakes run at once, not how many a second, because a source that closes frees its slot. The effect is availability only: the node answers its other connections more slowly. The cost is not measured and the node has no rate limit for new connections. *Closes it:* the distributed denial-of-service run of milestone M5, which measures it.
- **Residual, QUIC listener turned on by its owner (accepted 2026-11-08, restated 2026-12-27 and 2026-12-28):** the node has no QUIC listener by default: the default `--listen` is TCP only, and a QUIC address is listened on only when its owner passes it to `--listen` (the node then warns once at start). An owner who does accepts this residual, verbatim: "QUIC listens only on an address its owner passes to --listen; with a QUIC listener on, the node answers each Initial of a source that has not shown that it receives at its address with one Retry packet and does nothing more, so a spoofed Initial costs the node one short answer, no key exchange, no signature and no handshake slot: at 10 000 a second 0.4 processor cores, a running transfer at 944 Mbit/s and 0 of 36 QUIC connects failed; the answers take at most 15 bytes of upload for each 100 bytes of the flood, about 12 Mbit/s at 10 000 a second over IPv4, and while the upload is full at most 160 of them wait and the oldest gives way to a new one, so on an upload below about 50 Mbit/s that a transfer fills, such a flood makes some new QUIC connects fail; a source with a real address still makes the node pay an X25519 key agreement, an ML-KEM-768 encapsulation and a P-256 signature for each handshake, and only the firewall rule of the node guide limits that, at 50 Initials a second (burst 100) from one IPv4 address or IPv6 /56, but not for a sender on the same machine, whose packets can pass the rule as one; QUIC handshakes have 256 slots of their own, 8 for each source, each held for up to 5 s, so 32 real addresses that open about 52 connections a second refuse nearly every new QUIC connection; they take no TCP slot, so new TCP connections are still accepted; up to 256 Initials wait to be answered and the ones above that are dropped, so a member may have to send its first packet again; to a source it has not checked the node sends less than it received; open connections keep working; limit numbers are the defaults, the 15 bytes, the 12 and 50 Mbit/s, the 52 a second, the 32 addresses and the 5 s are computed, the 10 000 a second numbers are measured". Measured on 2026-12-27 on one machine with 8 processor cores, between containers on a link shaped to 1 Gbit/s, with a test server that has the transport and the connection gate of the node, the hybrid key exchange and the firewall rule loaded: it used 0.4 cores under the flood, so a host with fewer cores loses more of the transfer than these figures show, and 0 of the 36 TCP connects failed. Closer: the distributed denial-of-service run before Gate M5. `the_handshake_slot_time_is_five_seconds_on_every_transport` (`crates/node/src/node.rs`) pins the 52 a second, the 32 addresses and the 5 s. Pinned by `a_node_started_without_listen_prints_only_tcp_listen_lines`, `an_owner_quic_address_is_listened_on_served_and_warned_once`, `an_unvalidated_initial_takes_no_slot_and_a_real_client_connects`, `silent_quic_handshakes_fill_the_quic_slots_for_five_seconds_and_tcp_still_connects`, `quic_initials_take_no_share_and_handshakes_of_one_source_stop_at_theirs` and `an_initial_beyond_the_waiting_cap_gets_no_answer_from_the_node` (`crates/node/tests/integration/startup.rs`), the tests of `crates/node/src/connection_gate/ledger/quic_tests.rs` and of `crates/node/tests/quic_patch/retry_socket.rs`, and `the_guide_holds_the_tested_firewall_rule_for_quic_once` (`crates/node/src/guide_tests.rs`). What the firewall rule stops is shown by `e2e/harness/quic_filter.sh`.
- **Residual, a sender on the same machine passes the firewall rule for QUIC (stated 2026-12-28):** a program or a container on the machine of the node can hand the kernel up to 54 Initials in one send (computed: 1200 bytes each in one packet of at most 64 KiB), and the rule of the node guide sees one packet and reads its first byte only. When that byte is of an open connection the rule counts none of them: probed, 0 of 980 Initials were counted. So the 50 a second do not hold for such a sender. Who can do it already runs code on that machine, or perhaps in a virtual machine on it (not probed). *Bound:* the processor time that the node may use there; each address that it sends from still has at most 8 of the 256 QUIC handshake slots, but a program on the host itself has many addresses (127.0.0.0/8) and can fill them, and a source that does not echo the Retry token costs one short answer. The same happens for senders on other machines when the owner of the host turns on `rx-gro-list` or `rx-udp-gro-forwarding` at its network device; the kernel leaves both off, but the system of the host can turn them on, and the node guide says to look. A sender on another machine is held to the rule otherwise, because the listener does not ask the kernel to merge packets: `the_kernel_merges_no_packets_for_a_listener` (`crates/node/tests/quic_patch.rs`) and case E6 of `e2e/harness/quic_filter.sh`. Closer: the distributed denial-of-service run before Gate M5, which also runs this sender and decides on a host rule.

### 2.10 Phishing during device linking: QR and text code

**In scope:** an attacker who does not hold the seed and wants the user's existing device to send it to a device the
attacker controls, by tricking the user inside the linking flow ([ADR 0025 §10, linking](../adr/0025-device-linking-bundle.md#10-devices-the-user-steps)).
**Out of scope here:** an attacker who already holds the seed (section 2.6), and a new device whose operating system or
code is already hostile to its own user (sections 2.3, 2.4 and 2.7).

**Why this matters.** The seed is sent at step 2, before any comparison, and "only a new account stops someone who has
it" ([ADR 0025 §10, linking step 3](../adr/0025-device-linking-bundle.md#10-devices-the-user-steps); [ADR 0001 §2.5.2](../adr/0001-seed-and-identity-derivation.md#252-recovery)).
So a successful phish ends in the situation of section 2.6: a full-authority seed holder that revocation does not
stop. Everything that can prevent this happens before "Send".

**What the existing device does today, in order** ([ADR 0025 §10, linking step 2](../adr/0025-device-linking-bundle.md#10-devices-the-user-steps)).
These are the mitigations that the rows below cite by name. Linking by QR code is not built yet: the command line links
by the pasted text code only, and a QR would carry the same text. What the list says about the QR path is the design.

- **M-fingerprint:** it downloads the bundle and checks it against the bundle fingerprint in the text code (or the QR). A
  node that serves a different bundle fails the check.
- **M-hash:** it refuses to continue if the temporary id in the code is not the hash of the temporary identity key of the
  fetched bundle. The temporary identity has no post-quantum key, so its id is a `LinkingTemporaryId` with the formula of
  the temporary identity alone and never an `AccountId`
  ([ADR 0025 §2.3, "The temporary id"](../adr/0025-device-linking-bundle.md#23-what-is-signed-and-by-which-key);
  [ADR 0025 §10](../adr/0025-device-linking-bundle.md#10-devices-the-user-steps)). There is no continue-anyway action.
- **M-check-code:** it computes the 16-character check code (80 bits) from that fetched bundle, never from the pasted text,
  and shows it. The user confirms that the new device shows the same code. The confirmation is **required on the paste
  path**, the one that is built; on the QR path (not built yet) it is decided to be **only shown**.
- **M-ask:** it asks "Send your account to this device?".
- **M-gate:** it requires the password, or user presence where the hardware key enforces it (the no-password mode of tier T0,
  not built yet), before anything is sent.
  The password is checked locally, cleared after use and not remembered. The gate sits in the core/SDK operation, so
  the CLI and the bindings cannot skip it.
- **M-code-shape:** a text code (or a QR) holds no secret, works once and for 2 minutes, and is withdrawn at the node
  when the invitation closes (on the QR path, together with the QR). One parser handles both forms: fixed maximum size first, one canonical encoding, the Crockford look-alikes `I`,
  `L` and `O` refused, and a refusal never echoes the input. "Works once" means, in
  [ADR 0025](../adr/0025-device-linking-bundle.md) (section 2.9): the new device accepts one account's provisioning and
  then withdraws the code at the node, and the existing device provisions a code at most once; fetching the bundle
  from the node is not limited, so a racing observer cannot lock the user out.
- **M-paste-warning:** the existing device warns that a code someone sent must never be pasted.
- **M-seed-warning:** the linking screens say that the seed is the whole account, that it must never be given to
  anyone, and that only a new account takes it back
  ([ADR 0025 §10, "After a link"](../adr/0025-device-linking-bundle.md#10-devices-the-user-steps)). Built: `SEED_WARNING`
  in `crates/cli/src/commands/linking/screens.rs`. The existing device shows it inside the "Send your account to this
  device?" question (`send_question`), and the new device shows it on its code screen. When a linking fails after the
  send, the existing device says that the seed cannot be called back (`SENT_NOTE`, same file).

**After the link: the notice on the other devices (M-notice).** Decided in
[ADR 0025 §10, "After a link"](../adr/0025-device-linking-bundle.md#10-devices-the-user-steps); how it works is
[ADR 0027](../adr/0027-own-device-list-change-notice.md). Every device compares each verified `DeviceList` of its own
account with the devices it has already seen. When a key is added or a device is removed, and this device did not make
that change, it raises a notice that stays until the user answers it
([ADR 0027 §2.4](../adr/0027-own-device-list-change-notice.md#24-the-notices)). Built: the SDK raises and stores the
notice and hands it out through `Profile::own_device_events` and `Profile::pending_own_device_notices`
(`crates/sdk/src/profile/devices/own_observation/queries.rs`;
[ADR 0027 §2.5](../adr/0027-own-device-list-change-notice.md#25-where-the-code-lives-and-the-event-every-front-end-gets)).
The CLI prints every pending notice each time a command opens the profile (`crates/cli/src/notices.rs`). The owned handle lists the pending notices, grouped by change, with no node asked (`Handle::own_device_notices`), takes the answer "mine" or "not mine" for one change (`Handle::answer_own_device_change`: the identifier names the handle that listed it, an unknown or an already answered change is a typed error and the first answer stands; the answer signs, revokes, rotates and sends nothing) and gives a wake with no payload (`Handle::own_device_notice_wake`) that fires after a commit that raised notices and after an answer; it takes no event stream, so it has no queue. The desktop
client shows each notice until it is answered with "mine" or "not mine": over the whole window at an unlock, and as a line
at the top of every screen after "Decide later" and for a change that comes while the app is open. The notice leads to the
guide for an exposed seed ([Security rules of the desktop client](desktop-client.md), rule 34b). The full screen, with the
history of the answered notices, is planned for milestone M4, and so are the events for bots
([ADR 0027 §4, R1](../adr/0027-own-device-list-change-notice.md#4-residual-risks)).

What none of these can do: the existing device cannot tell whose hands the new device is in. Every check above proves
that the code, the bundle and the key are consistent with each other, and none proves that the new device belongs to
the user. The comparison at step 3 does not help either, because a device that received the seed shows the right
account number ([ADR 0025 §10, linking step 3](../adr/0025-device-linking-bundle.md#10-devices-the-user-steps)).

**Attack 1: an attacker-supplied QR or text code.**

- *Attacker:* the attacker runs the new-device side on a device of its own and gets the user to scan its QR or paste its
  text code on the user's existing device: a QR shown over a video call, a screenshot or a photo sent in a chat, or a
  printed or on-screen "log in here" QR. Because the new device is the attacker's, every consistency check passes:
  the fingerprint, the hash and the check code are all computed from the attacker's genuine bundle.
- *Mitigation today:* M-code-shape (a code that is not fresh or was used is refused; the 2-minute window means the
  attacker must be live), M-ask, M-seed-warning and M-gate. The user must unlock their own device, and the attacker
  never sees the password. On the paste path M-check-code is required, but see attack 3 for why it does not protect
  here.
- *Residual risk (severity: high):* when QR linking is built, the user can press Send on the QR path without comparing
  the check code, because the comparison is required only on the paste path. A user who scans a QR that is not on a device in
  their hands passes every automatic check. What remains is the user reading "Send your account to this device?" and
  the seed warning, and saying no.
- *Decided on 2026-10-24:* the check code stays optional on the QR path. Step 2 shows it there and
  requires it only on the paste path
  ([ADR 0025 §10, "After a link"](../adr/0025-device-linking-bundle.md#10-devices-the-user-steps); decision row
  "Revoked devices, linking notices and prekey refresh", point 2, in
  [ADR 0025 §11](../adr/0025-device-linking-bundle.md#11-decision-rows)). The residual above is the accepted cost of
  that decision.
- *Proposed follow-up (not in the spec today):* show on the confirmation screen where the code came from (scanned or
  pasted).

**Attack 2: lookalike check codes and partial checks.**

- *Attacker:* between a user's genuine new device and the user's existing device, the attacker swaps the QR or text
  code for its own (a chat or mail relay, a shoulder-surfed or retaken photo, a swapped clipboard). The existing device
  then shows the attacker's check code, and the user is meant to notice that it differs from the one on the genuine new
  device. The attacker's only way through is to make the two codes look equal: grind signed bundles until the first
  bytes of the fingerprint match the target, or rely on a user who compares only part of the code. The attacker has the
  target as soon as it sees the genuine code, and has 2 minutes.
- *Mitigation today:* the code is 80 bits, computed from the fetched bundle (M-check-code, M-hash), so a swapped payload
  cannot carry a forged code. Matching all 16 characters costs about 2^80 trials, which no attacker can pay in 2
  minutes. The Crockford alphabet has no `I`, `L`, `O` or `U`, and the parser refuses `I`, `L` and `O` in input, so
  those characters cannot be confused with `1` and `0` ([ADR 0025 §10, text-code parser](../adr/0025-device-linking-bundle.md#10-devices-the-user-steps)).
- *Residual risk (medium):* the cost falls with every group the user skips: 4 characters are 2^20 trials, 8
  characters 2^40, 12 characters 2^60. One group (2^20) is trivial for any machine. Two groups (2^40 signed bundles)
  cannot be finished in 2 minutes on one machine, but they are within reach of a funded attacker with many machines
  (an estimate, not a spec value). The spec says nothing about how much of the code the user must compare.
  Pairs of similar glyphs that Crockford keeps (`5` and `S`, `8` and `B`, `2` and `Z`) can still be misread. The prompt,
  as the spec words it, is a yes-or-no question ("does the new device show the same code?"), which invites a quick
  "yes".
- *Decided on 2026-10-24:* the user is not made to type or pick the whole code
  ([ADR 0025 §10, "After a link"](../adr/0025-device-linking-bundle.md#10-devices-the-user-steps)). The residual above
  is the accepted cost of that decision.
- *Proposed follow-up (not in the spec today):* fix the grouping and the glyph set in the UI copy item.

**Attack 3: a code pasted from a chat or an email (no proximity).**

- *Attacker:* the attacker sends the victim a text code ("paste this to restore your access", "support needs you to
  link this device") and stays on the line. A QR can be relayed the same way, but the text code was added exactly for
  the case where nothing is in front of the user, so it is the easier carrier. The attacker sees the same check code on
  its own device that the victim's existing device shows.
- *Mitigation today:* M-paste-warning, M-check-code (required on this path), M-gate and M-code-shape (no secret in the
  code, one use, 2 minutes). The spec recognises that the text code "is not the same protection as the QR"
  ([ADR 0025 §10, linking step 1](../adr/0025-device-linking-bundle.md#10-devices-the-user-steps)).
- *Residual risk (high):* the check code answers "is this the device whose code I pasted?", and the attacker's device
  is exactly that, so the comparison succeeds whenever the attacker reads out its code, which the attacker will do on
  request. The check code helps against a swap (attack 2) and against nothing else. The only mitigation that is left on
  this path is the warning text and the user's judgement; the warning is not a gate, it can be dismissed, and nothing in
  the spec says it is shown at the moment of pasting rather than earlier.
- *Proposed follow-up (not in the spec today):* show the paste warning on the confirmation screen itself, next to the
  check code, in plain words ("Someone sent you this code. Never continue.") whenever the code came from the paste path;
  consider an extra explicit step that is not a yes/no; consider that the paste path is offered only where the camera
  path is unavailable, as the spec intends. The copy belongs to the UX item.

**Attack 4: social engineering under time pressure.**

- *Attacker:* the attacker uses the 2-minute expiry as the pressure ("it expires in a minute, hurry"), poses as support
  or as a contact in trouble, and walks the victim through the screens. The expiry that bounds replay (M-code-shape)
  is also the attacker's lever.
- *Mitigation today:* the password or presence gate, which nobody can do on the victim's behalf; the order "scan,
  check, confirm, send" with no continue-anyway, and the gate in the core/SDK operation, so no front end offers a faster
  path that skips it ([ADR 0025 §10, linking step 2](../adr/0025-device-linking-bundle.md#10-devices-the-user-steps)). The spec does not claim
  that the 2-minute expiry reduces pressure; it exists to bound replay. The question itself states the consequence:
  the seed is the whole account, never to be given to anyone, and only a new account takes it back (M-seed-warning).
  After a successful phish, the user's other devices raise a notice that a device was added (M-notice).
- *Residual risk (high):* nothing in the spec limits what a user does when told to act fast. The password gate proves
  that the owner is present, not that the owner understands what is sent, and a user under pressure can skip the
  warning. There is no cooldown, and the contacts are not told. The notice on the other devices detects the link; it
  does not prevent it. The seed holder acts first, and the only remedy is a new account
  ([ADR 0027 §4, R1 "Detection, not prevention"](../adr/0027-own-device-list-change-notice.md#4-residual-risks);
  [ADR 0001 §2.5.2](../adr/0001-seed-and-identity-derivation.md#252-recovery)); section 2.6 shows revocation does not
  stop that holder. The notice can also come late or never: a device sees the change only when a list that carries it
  reaches the device, and an attacker who controls every node the device reaches can hold the list back
  ([ADR 0027 §4, R2 "Lag and withholding"](../adr/0027-own-device-list-change-notice.md#4-residual-risks)).
- *Proposed follow-up (not in the spec today):* the UI never shows a countdown on the existing device. It needs a spec
  decision and a UX item.

**Attack 5: the new device spoofs the UI.**

- *Attacker:* the new device is the attacker's and shows what it likes: a branded "Pigeon Swarm" look-alike screen
  (or a web page, section 2.7), a check code that matches whatever the victim's device shows, and, after the seed has
  been sent, the right account number at step 3. A variant is a fake screen that asks the user to type the seed
  ("recover your account") instead of linking.
- *Mitigation today:* the screens that decide are on the existing device, which the attacker does not draw: M-ask,
  M-check-code, M-gate. The existing device's question also says that the seed must never be given to anyone
  (M-seed-warning). The check code is computed from the bundle the existing device fetched, not from anything the new
  device sends. The seed is not typed in linking: the flow of
  [ADR 0025 §10, step 2](../adr/0025-device-linking-bundle.md#10-devices-the-user-steps) sends it as a libsignal message, so this follows from
  the flow and is not an explicit spec sentence. The user types the seed only in recovery and in "Check my paper copy"
  (64 characters, or 80 with the check letters; [ADR 0001 §2.5.2](../adr/0001-seed-and-identity-derivation.md#252-recovery), [ADR 0001 §2.1.2](../adr/0001-seed-and-identity-derivation.md#212-the-seed-canonical-form-and-typed-input)).
- *Residual risk (high for the seed-typing variant, otherwise as attack 1):* nothing the new device shows can be
  trusted, and the spec places no weight on it. The check code the attacker's screen shows is correct by
  construction, so it is not evidence of anything. A user who types the seed into a look-alike receives no protection
  from the linking design at all. The linking screens say the seed must never be given to anyone, but the recovery
  screens do not, and no screen says that the seed is typed only into the user's own app. Web look-alikes are a risk
  of the origin (section 2.7).
- *Proposed follow-up (not in the spec today):* a line on the recovery screens that says the seed is never given to
  anyone, and a line on the recovery and linking screens that says the seed is typed only into the app the user
  installed from the official source; for the web, the reproducible bundle and trusted origin already recommended in
  section 2.7. No attestation of the new device
  exists, and none is proposed: it would need a trusted hardware root the spec does not have.

**Summary of proposals.** None of these is a rule today; each needs a decision on the spec and a work item.

1. Show where the code came from (scanned or pasted) on the confirmation screen (attack 1).
2. Fix the grouping and the glyph set of the check code in the UI copy (attack 2).
3. Show the paste warning on the confirmation screen, next to the check code (attack 3).
4. Never show a countdown on the existing device (attack 4).
5. Say on the recovery screens that the seed is never given to anyone, and on the recovery and linking screens that it
   is typed only into the app installed from the official source (attack 5).

**Decided on 2026-10-24**
([ADR 0025 §10, "After a link"](../adr/0025-device-linking-bundle.md#10-devices-the-user-steps)). Built: the other
devices are notified (M-notice), and the linking screens state the consequence and that the seed must never be given to
anyone (M-seed-warning). Decided against: the check code stays optional on the QR path (attack 1), and the user is not
made to type or pick the whole code (attack 2). The residuals of attacks 1 and 2 are the accepted cost.

### 2.11 Device linking: the temporary bundle, its node and the provisioning

**Status.** This section restates [ADR 0025](../adr/0025-device-linking-bundle.md) and ADR 0025 §9, which hold its values and rules. ADR 0025 is **Accepted** (2026-10-28; a custom
construction; linking runs only through nodes of the public network in v1). Section 2.10 covers the user being tricked; this section covers the machinery: the temporary bundle at a node,
the code, the provisioning and the answer that carries the new device's key.

| Attack | What stops it | What remains |
|---|---|---|
| **Squatting:** opening or binding a temporary queue for an `AccountId` the attacker chooses | The temporary id is computed from the bundle's temporary identity key and the bundle must be signed by that key; the node refuses an id it holds as a real account and a second bundle for a live id | Needs a SHA-256 preimage or the victim's identity key |
| **Exhausting a node:** filling the live-invitation cap or the linking reserve | 2 live invitations per source prefix, a publish rate per prefix, a cap derived from the reserve | Many prefixes can deny linking at one node; the cap counts invitations but does not reserve space, so a provisioning can fail at the upload after the password (ADR 0025 R8); the new device uses another node |
| **Replay** of an old bundle, provisioning, read or close proof, or answer | Clock window on the bundle, the node's lifetimes, node-bound one-time nonces, the new device's one-account rule, the existing device's one-reply rule | A closed bundle can be published again for a few minutes; it opens an empty queue nobody can read |
| **Wrong-node code:** an edited code that names another node | The node is authenticated by the peer id in the code; the bundle must match the code's fingerprint; the provisioning is encrypted to the temporary identity | Denial of service, and that node learns the existing device's address and, if it relays the provisioning, the account (below) |
| **Fingerprint substitution** | The fingerprint pins the bundle bytes, the account id must be the hash of the fetched key, and the 80-bit check code (section 2.10) differs for any other bundle | As section 2.10, attack 2 |
| **A node or code observer provisions the new device with its own account** | The provisioning must carry a nonce that is only in the code, never at the node; the seed must belong to the account that sent it; two accounts read means everything is refused | An observer of the code who races alone is accepted by N1 to N6 and caught at step 3, before activation: the new device shows the observer's account number, which differs from the account number on the user's device (ADR 0025 §10 step 3, §9.9; ADR 0025 T12, R6; tests `an_observer_with_the_nonce_alone_is_accepted_and_the_new_device_shows_its_account_number`, `when_the_users_provisioning_lands_after_the_decision_the_two_account_numbers_differ`). With an honest node the user's own send fails once the invitation is closed and the user's device shows no number, while the new device shows the observer's; the user must not activate a device that shows a number the existing device does not |
| **A correspondent that holds a write grant fakes the new device's answer** to get its own key into the `DeviceList` | The answer is accepted only while a linking is pending, only as a message that decrypts on the provisioning session, once, after both users confirmed the account number | None found |

**What the node of the code learns.** The provisioning travels like any blob, and its clear header and the libsignal
session start name the sender's account (threat model §2, "Swarm node" row). So that node learns
**that the account adds a device, when, and the addresses of both devices**. It does not learn the seed, the grants,
or their number. It does learn the sender's account (the session start names it), so the account number of step 3 is no secret from it (ADR 0025 R7).
Not protected until the sealed sender is built: its design is in milestone M2.4 and it is built in milestone M2.8, before
Gate M2; after that no linking `Put` names an account, a device or an identity key in a header the node reads. The
addresses of both devices and the time stay visible to that node.

**Memory.** The temporary keys and the temporary session live only in memory and are wiped at the end; libsignal's own
copies are not wiped, as for every session (ADR 0025 R9; ADR 0001 section 3).

**Linking into private networks.** [ADR 0026](../adr/0026-linking-into-private-networks.md) is **Accepted**. No client holds a private network's `pnet` key or a membership
certificate, and a private node's client endpoint admits any client, so a new device needs only the address of a node
of each of the account's private networks. ADR 0026 has the existing device put a few such addresses
inside the encrypted provisioning. Not built yet: the address trailer of the provisioning and the rules E7a, N3 and N9
(ADR 0026; ADR 0025 §9), so the rows below state the claims of that design, except where a row names a test.

| Attack | What stops it | What remains |
|---|---|---|
| **The node of the code learns the account's private nodes** from the provisioning | The addresses travel inside the provisioning, which is encrypted to the new device and always the same size | Nothing learned |
| **A code observer steers the new device to nodes of its choice** by provisioning its own account with its own addresses | The nonce, seed and one-account checks do not refuse an observer who provisions alone (it passes N1 to N6, T12); step 3 shows the observer's account number, so the user's comparison refuses it before activation. After the acceptance and before the user confirmed, the only outbound request is the one refusal `Put` (kind `0x02`: two plaintext bytes, padded and sealed) to the reply node the caller names, never an address taken from the unconfirmed provisioning; the new device dials no node of its own and fetches no directory (ADR 0025 §9.9; test `numbers_differ_after_an_observer_provisioning_sends_only_the_refusal_and_wipes`). The trailer of client-endpoint hints (ADR 0026 N9) is not built yet: the work that builds it adds the test that none of its addresses is dialled before the confirmation | A user who confirms a number that does not match links the new device into the observer's account and gives it the observer's node addresses; with an honest node the user's seed never left the user's device (the user's own send failed), with a late put it was already sent |
| **A malformed or hostile address list** (oversized, out of order, a network outside the account, the public network, a non-canonical or relayed address) | Every count and length is capped before parsing; the list is parsed strictly with the same parser as rendezvous client addresses; any failure refuses the whole provisioning | A genuine list may name LAN addresses (allowed for LAN-only networks): at most 8 authenticated dials per network |
| **A listed node that has moved or has another key** | Each dial is authenticated by the peer id in the address; a mismatch is a failure, never a fallback | Linking fails closed and the new device wipes what it received; the seed was already sent (ADR 0025 R6). A host that now sits at a listed address with another peer id still completes the transport handshake, so it learns the new device's IP before the new device closes the connection |
| **A listed node that was expelled from the network** and still answers | None: the peer id proves the node's key, not its current membership (an expelled node keeps its key and a client cannot verify membership) | That node can drop the reply, serve a stale but validly signed `DeviceList`, or take a mailbox registration that no member replicates; the same already holds for any client's peer cache (ADR 0026 H-R5) |
| **One private node sees both the mailbox registrations and the account's requests** of the new device | With two reachable nodes the new device sends the mailbox registrations to one and the account's `DeviceList` fetch, the reply and the bundle to the other (ADR 0021 §2.13.1); the existing device lists at least two nodes per network when it knows them | With only one reachable node that node sees both on separate connections with separate keys and can tie them by address and time. The rule of ADR 0021 §2.13.1 applies per network and a node can serve several networks, so a node that serves two of the account's networks can be class N in one and class U in the other and tie the new device's mailbox registrations to the account the same way (ADR 0026 H-R6); a general cross-network class rule for every client is a follow-up to ADR 0021 §2.13.1 |
| **A private node ties the existing device's mailbox to the account**, together with the node of the code | — | Not protected until the sealed sender is built (milestone M2.8, before Gate M2): the reply's clear header names the temporary account, which the node of the code maps to the real account (ADR 0026 H-R1) |
| **A removed device keeps the addresses** | Nothing to revoke: the addresses are not credentials and a client endpoint admits anyone; the device's authority ends with the next `DeviceList` | It can do what any stranger who knows those addresses can do |

**What a private node learns** when a new device first connects to it: the new device's address and, if it is the node
that gets the account's requests, that the account added a device, which the account's next `DeviceList`, published in
that network, tells every node anyway; the node that gets only the mailbox registrations learns the address and the
registrations, with no account named. It learns no
network key, certificate or other secret, because none travels; the network's administrators learn nothing.

### 2.12 An attacker with a quantum computer: open residuals

[ADR 0012](../adr/0012-crypto-agility-and-pq-roadmap.md) decides what v1 protects against a future quantum computer
([ADR 0012 §1.3](../adr/0012-crypto-agility-and-pq-roadmap.md#13-where-v1-is-exposed-inventory)). The content of
one-to-one messages is protected against recorded traffic (PQXDH, then the Triple Ratchet with SPQR: stage Q0,
[ADR 0012 §2.6](../adr/0012-crypto-agility-and-pq-roadmap.md#26-one-to-one-chats-stage-q0)); communities are not built,
and their post-quantum stage Q1 is planned with the communities work (milestone M6;
[ADR 0012 §2.5](../adr/0012-crypto-agility-and-pq-roadmap.md#25-stages-of-the-post-quantum-roadmap),
[§2.7](../adr/0012-crypto-agility-and-pq-roadmap.md#27-communities-stage-q1)).
The `IdentityDoc`, the `DeviceList` and the `Profile` carry an `XEdDSA` and an ML-DSA-87 signature, and a verifier
requires both ([ADR 0012 §2.8](../adr/0012-crypto-agility-and-pq-roadmap.md#28-signatures-stage-q2)). The
`HandleEntry` is built the same way, with both signatures required ([ADR 0030](../adr/0030-usernames.md); design
[ADR 0012 §10.6](../adr/0012-crypto-agility-and-pq-roadmap.md#106-dual-signatures-stage-q2)). The `AccountId`
commits to the ML-DSA-87 key as well as to the classical one
([ADR 0012 §2.4](../adr/0012-crypto-agility-and-pq-roadmap.md#24-what-forces-a-new-account)), so a contact that holds an
`AccountId` holds the post-quantum key with it. Ten items are recorded here, in the form of section 2.9: what the
attacker can do, the bound today, and what closes it. Nine of them are open; "Forgery or withdrawal of handle entries"
is closed and built ([ADR 0030](../adr/0030-usernames.md)). The items PQ-7, PQ-16 and PQ-18 are those of
[ADR 0012 §4](../adr/0012-crypto-agility-and-pq-roadmap.md#4-open-work).

**Active impersonation of a device session.** The closer below is decided in [ADR 0032](../adr/0032-device-auth-pq-signature.md) (milestone M2.6a), not built.

- *Attacker:* an active attacker with a quantum computer derives the private keys of an account's classical identity
  key and of a listed device's authentication key from their public keys. Libsignal sessions authenticate by the
  classical identity key, and the prekey signatures and the safety number are classical too
  ([ADR 0012 §2.6, "Open and accepted"](../adr/0012-crypto-agility-and-pq-roadmap.md#26-one-to-one-chats-stage-q0));
  the session binding is an `XEdDSA` signature by the classical device authentication key
  ([ADR 0011 §2.6.3](../adr/0011-identity-signing-domains.md#263-the-bound-reply-session-cb1),
  checked at [ADR 0011, step 5](../adr/0011-identity-signing-domains.md#decrypt-then-bind)).
  Message content of one-to-one sessions is post-quantum (PQXDH with ML-KEM-1024, then SPQR), but their
  authentication is classical. So the attacker can open a session as a listed device of the account whatever the peer pinned, and the safety number
  does not show it, because it covers the same classical keys
  ([ADR 0012 §2.8, "What it does not give"](../adr/0012-crypto-agility-and-pq-roadmap.md#28-signatures-stage-q2)).
  Neither the pinned ML-DSA-87 key nor a safety-number comparison is a defence against it: the safety number covers the
  classical keys and the PQ key hash, and a session never checks the PQ key.
- *Bound today:* the attacker must be active and hold a quantum computer. The `AccountId` commits to the ML-DSA-87
  key, so the attacker can only claim a device that the contact's verified `DeviceList` already lists, because
  the dual signatures of the `IdentityDoc`, the `DeviceList`, the `Profile` and the `HandleEntry` stop it from forging
  the records (no added device, no replaced key, no changed `Profile`;
  [ADR 0012 §2.8, "What it does not give"](../adr/0012-crypto-agility-and-pq-roadmap.md#28-signatures-stage-q2)).
  At first sight of an account the next residual applies. CB1 is not the weaker link: an adversary that can forge the device
  authentication key could also break the classical authentication of PQXDH itself
  ([ADR 0011 §2.6.3, "What it does not give"](../adr/0011-identity-signing-domains.md#263-the-bound-reply-session-cb1)).
- *Closes it:* a second signature by the device's own ML-DSA-87 key, whose hash its `DeviceList` entry lists, and the
  crypto-agility review work (PQ-16), before Gate M5 (planned work, not built yet;
  [ADR 0012 §8, R3](../adr/0012-crypto-agility-and-pq-roadmap.md#8-residuals-and-abuse-cases)). Each device gets its
  own ML-DSA-87 key, drawn at random and never derived from the seed or the identity key; the device bundle and the CB1
  session binding will carry the device `XEdDSA` signature and an ML-DSA-87 signature by that key, both required
  (milestone M2.6a, before Gate M2). PQ-16 checks libsignal upstream for PQ-authenticated sessions at each gate and
  opens the adoption work in the next milestone when they exist: libsignal's own handshake stays classical. Until the
  device signature is built, session authentication stays classical. The post-quantum key inside `AccountId` and the PQ verification string of PQ-18 do not make
  sessions post-quantum authenticated
  ([ADR 0012 §2.8, "What it does not give"](../adr/0012-crypto-agility-and-pq-roadmap.md#28-signatures-stage-q2);
  [ADR 0012 §2.4](../adr/0012-crypto-agility-and-pq-roadmap.md#24-what-forces-a-new-account)): libsignal sessions
  authenticate by the classical identity key whatever the `AccountId` commits to. PQ-7 makes the README,
  the security documentation and the About screen say that authentication is classical
  ([ADR 0012 §2.10](../adr/0012-crypto-agility-and-pq-roadmap.md#210-what-the-project-says);
  [ADR 0012 §4, PQ-7](../adr/0012-crypto-agility-and-pq-roadmap.md#4-open-work)); that is
  wording, not a fix.

**First sight of an account.**

- *Attacker:* the same attacker, at a contact's first sight of an account. Since the `AccountId` commits to the ML-DSA-87
  key as well as the classical one
  ([ADR 0012 §2.4](../adr/0012-crypto-agility-and-pq-roadmap.md#24-what-forces-a-new-account);
  [ADR 0001 §2.9.1](../adr/0001-seed-and-identity-derivation.md#291-accountid-a1-and-canonical-identity-keys-a2)), the attacker
  who derived the classical private key of a victim can no longer sign a valid `IdentityDoc` for the victim's `AccountId`
  with an ML-DSA key of its own: a record with the victim's real classical key next to a foreign PQ key hashes to another
  account and is refused at the `AccountId` step, before any signature
  ([ADR 0012 §10.6](../adr/0012-crypto-agility-and-pq-roadmap.md#106-dual-signatures-stage-q2), refusal order). That closes first sight on
  every path that carries the full 32-byte `AccountId`: a link, a QR code, an invitation, a contact card, the safety number,
  a governance list, and the first store of a record on a node or in a swarm after churn. Three first-sight paths do not
  carry the full `AccountId`. By **full handle** (the sdk call `find_username` is built) the lookup key holds only the
  80-bit suffix of the `AccountId`
  ([ADR 0030 §1](../adr/0030-usernames.md#1-what-a-username-is-as-built)), so the attacker needs a key set whose
  `AccountId` matches those 80 bits. By **bare-name search** (the sdk call `search_usernames` is built) and by a **first
  message from a stranger** the contact trusts the person it is shown, not a key under a known `AccountId`, so the
  attacker's own account is as good as any.
- *Bound today:* on the full-handle path the attacker must grind key sets until 80 bits of the `AccountId` match: about
  2^80 classical work, each try one classical key and one 86-byte SHA-256 of the `AccountId` (the attacker fixes one
  ML-DSA-87 key, so its `pq_key_hash` is computed once). That is impractical for a classical attacker; against a quantum
  attacker Grover needs about 2^40 calls that run that key generation and hash in the circuit, and no post-quantum
  level is claimed for it. After a pin the pin rule also holds: a
  verifier that has pinned a PQ key for an account refuses any different PQ key for that account. The handle is an alias
  and never proof of identity; contacts pinned by `AccountId`, the safety number and the unverified label are the
  defences (the command line stores a new contact unverified and prints its safety number; the desktop client shows the
  account number beside the name where the person decides, labels every contact that was not compared "Not verified",
  and compares the safety number).
- *Closes it:* the paths that carry the full `AccountId` are closed by construction. The remaining residual is the
  80-bit full-handle path; it is bounded by the work above and by the display rules, and no work widens the suffix,
  which would change the display rule of the username design (the desktop client shows the whole suffix where the
  person decides, and marks the contacts that are shown by the same name); the crypto-agility review work (PQ-16), before Gate M5, re-reads the bound at each gate. The
  safety number covers the PQ key through the `AccountId`
  ([ADR 0025 §10, "Verification"](../adr/0025-device-linking-bundle.md#10-devices-the-user-steps)), so a user who compares it is covered with no
  extra step. PQ-18 (built, milestone M1.5) is therefore not the closer of this residual: its comparable string is built
  (`Profile::contact_safety_number`, `crates/sdk/src/profile/directory/trust.rs`), and its test that an identity change
  of a pinned account is shown exists (`crates/sdk/src/profile/sessions/first_message/tests/sessions/identity_change.rs`)
  ([ADR 0012 §4](../adr/0012-crypto-agility-and-pq-roadmap.md#4-open-work)). A comparable string closes the first-sight gap only for users who compare.

**Transport metadata.**

- *Closed, the recording:* an observer that records transport traffic now cannot decrypt it later with a quantum
  computer alone. Every TCP and QUIC connection between nodes and clients runs libp2p TLS 1.3 with the hybrid
  X25519MLKEM768 group and no other, and a peer without that group, or with `/noise` alone, gets no connection
  ([ADR 0012 §7, item 9](../adr/0012-crypto-agility-and-pq-roadmap.md#7-alternatives-rejected);
  [ADR 0004 §6](../adr/0004-crate-graph.md#6-cryptographic-toolkits-below-other-crates)).
- *Attacker, what stays open:* an active attacker with a quantum computer at the time of the connection. The transport's
  authentication is classical, so such an attacker can pass as a node or stand between the two ends and read the
  metadata of that connection
  ([ADR 0012 §1.3, row "Transport"](../adr/0012-crypto-agility-and-pq-roadmap.md#13-where-v1-is-exposed-inventory),
  column "Forgery by a future quantum computer").
- *Residual, the category of the group:* the hybrid uses ML-KEM-768, NIST category 3, where the content of messages uses
  ML-KEM-1024, category 5. `rustls` 0.23.46 offers no hybrid group with ML-KEM-1024, only the pure group, which breaks
  the rule that a new family enters as a hybrid (AG7). In a private network the `pnet` layer adds a 256-bit symmetric
  key under the TLS handshake (built).
- *Bound today:* the transport protects metadata only; the content keeps the protection of its own layer.
- *Closes it:* for the authentication, the ML-DSA-87 node key in the TLS handshake for the nodes of a private network,
  in milestone M3, and for every other connection the crypto-agility review work (PQ-16), before Gate M5; for the
  category, the same review, when `rustls` ships a hybrid group with ML-KEM-1024 (planned work, not built yet;
  [ADR 0012 §8, R5](../adr/0012-crypto-agility-and-pq-roadmap.md#8-residuals-and-abuse-cases)).
  The mailbox and intro-queue proofs stay `XEdDSA`, and the transport does not change them
  ([ADR 0012 §2.8](../adr/0012-crypto-agility-and-pq-roadmap.md#28-signatures-stage-q2)); their residual is
  "Mailbox and intro-queue proofs" below. PQ-7 makes the README, the
  security documentation and the About screen say that the transport has a hybrid key exchange and a classical signature
  ([ADR 0012 §2.10](../adr/0012-crypto-agility-and-pq-roadmap.md#210-what-the-project-says);
  [ADR 0012 §4, PQ-7](../adr/0012-crypto-agility-and-pq-roadmap.md#4-open-work)); that is
  wording, not a fix.

**Forgery or withdrawal of handle entries.**

- *Attacker:* the same attacker, against an account's username. It derives the account's classical identity key and
  tries to sign entries and withdrawals for the account: withdraw its entries, publish names the user did not choose
  (also in a network where the user chose not to publish), or publish an entry with the highest `version`, so that the
  account's own later entries under that key are refused for at least 90 days.
- *Bound today:* the node and the sdk build the handle record ([ADR 0030](../adr/0030-usernames.md)). Every `HandleEntry`, entry or withdrawal, carries an
  `XEdDSA` and an ML-DSA-87 signature by the account's identity keys, and a verifier requires both
  ([ADR 0012 §10.6](../adr/0012-crypto-agility-and-pq-roadmap.md#106-dual-signatures-stage-q2)). The entry carries
  the ML-DSA-87 key, and the verifier checks that the two keys hash to the entry's `AccountId` before any signature.
  So the classical key is not enough: the attacker would also need the ML-DSA-87 key, which comes from the seed. An
  entry signed with keys of the attacker's own names another account and is refused before any signature. Pointing a
  handle at a key set of its own still needs an 80-bit `AccountId` match
  ([ADR 0012 §1.3, row "Handle entries, mailbox proofs"](../adr/0012-crypto-agility-and-pq-roadmap.md#13-where-v1-is-exposed-inventory)).
- *Closes it:* the dual-signed design of the handle entry
  ([ADR 0012 §10.6](../adr/0012-crypto-agility-and-pq-roadmap.md#106-dual-signatures-stage-q2);
  [ADR 0012 §5, question Q6](../adr/0012-crypto-agility-and-pq-roadmap.md#5-decided-values-q1-to-q9)) and the username
  implementation that builds it (the record, its refusal order and the node limits, [ADR 0030](../adr/0030-usernames.md)).
  A device signs each record with the later of its clock and the `published_at` of the last record a node held, so a lower time cannot
  lock the user out of leaving findable-by-name, and a record that every node refused raises nothing. The device
  follows a held time, and the time of the entry that introduced the name, only while it is not later than its own
  clock plus the maximum clock skew (default 300 seconds, at most 3 600; equal is used), and a node's refusal of a
  lower `published_at` does not count a held record later than the node's clock plus its skew. So a clock pushed
  ahead and one node that took the record cannot lock the later steps or the rename limit of the account
  ([ADR 0030 §2.1](../adr/0030-usernames.md#21-the-refusal-order) and [§3](../adr/0030-usernames.md#3-the-client)).

**Pre-dated replay of a handle entry.**

- *Attacker:* an attacker who pushes the clock of an account's device ahead (a spoofed time source), so that the
  device signs a record with a `published_at` of `F`, far in the future, and a node that keeps that record (a node
  of the attacker, or one with an equally wrong clock). The record is public: lookups serve it.
- *Bound today:* the attack needs both the spoofed device clock and a node that keeps the record. The replayed
  record is the account's own signed record, so it names the right account: no impersonation and no change of
  binding. Severity LOW: the account's earlier name or state shows again (privacy of an unpublish). Readers drop the
  record until their clock reaches `F` minus the skew (`verify_served`, refusal order step 4). From then it is live
  for at most 90 days plus the skew. A higher `version` that the account holds under the same key at that time
  refuses it (`Stale`). A withdrawal expires after 90 days, so an unpublish does not stop it. A device that keeps using
  the name renews its entry as a higher `version` once the oldest entry a node holds is 60 days old (`renew_after_days`,
  30 to 80; [ADR 0030 §3](../adr/0030-usernames.md#3-the-client)), so a name whose publishing device keeps running
  never runs out of its 90 days (the bound and the closing work are in the "Renewal" bullet of that section), and a held
  renewal refuses an older replayed record the same way.
  The time `F` is chosen by the attacker, so the window is not bounded in time.
- *Closes it:* the signed-record-times work, in milestone M2.6b, which needs the multi-node record fetch
  work: the sdk signs a device-set time only within the skew of the clocks of a quorum of nodes. A second,
  independent time source is the only bound on how far ahead a device signs; with one node per call, that node can
  be the attacker.

**Mailbox and intro-queue proofs.** The device part of the closer below is decided in [ADR 0032](../adr/0032-device-auth-pq-signature.md) (milestone M2.6b), not built.

- *Attacker:* the same attacker, against a device's mailboxes and its intro queue. Every proof of the mailbox access
  control is a classical `XEdDSA` signature
  ([ADR 0021 §2.1.1](../adr/0021-mailbox-write-permission.md#211-keys-and-identifiers-values-and-rules)): the mailbox key `MK` signs the registration
  record ([ADR 0021 §2.3.1](../adr/0021-mailbox-write-permission.md#231-registration-values-and-rules)), the read
  ([ADR 0021 §2.4.1](../adr/0021-mailbox-write-permission.md#241-reading-the-purpose-of-every-challenge-values-and-rules)) and the confirm that deletes
  read blobs ([ADR 0021 §2.8.1](../adr/0021-mailbox-write-permission.md#281-replay-window-confirm-floor-and-confirmed-set-values-and-rules)); the write
  key `WK` signs every `Put`; the device authentication key signs the intro read and the intro confirm
  ([ADR 0021 §2.7.1](../adr/0021-mailbox-write-permission.md#271-a-strangers-first-message-the-intro-queue-values-and-rules)); the two notify subscribes, which are built ([ADR 0036](../adr/0036-mailbox-new-message-notice.md#22-the-rules), rule 3) are the same proofs under their own domains, `MK` for the mailbox stream and the device authentication key for the intro stream, and move to the hybrid proofs with the reads they copy (`pigeon.mailbox-notify.v2`, `pigeon.intro-notify.v2`); the bound below is unchanged, because an attacker who holds `MK` or the device key reads the mailbox anyway). `MK_public` and
  `WK_public` are in the registration record, which every node that holds the mailbox holds and which replication
  copies; the device authentication key is in the public `DeviceList`. The attacker who holds a record or the list
  derives the private keys and can then: with `WK`, write into the mailbox; with `MK`, sign a registration of a higher
  version with a write key of its own, so that the node refuses every grantee's `Put` with `DENIED`, read the blobs and
  confirm (delete) them before the device reads them; with the device authentication key, read and confirm the device's
  intro queue at each of its custodian nodes. A rotation does not exclude this attacker: the new registration carries
  the new `WK_public` (section 2.6).
- *Bound today:* the attacker must hold a quantum computer. The harm is availability and message loss, never content:
  every blob is a PQXDH or SPQR ciphertext padded to its bucket, and a blob the attacker writes does not decrypt in any
  session of the device (a session opened as a listed device is the first residual of this section). In numbers, per
  mailbox (one per device and network): writes up to the byte cap of a mailbox,
  `max_total_bytes / max(held, max_mailboxes, 1)` and never below 1 MiB, and up to `max_blobs_per_mailbox` blobs, after
  which legitimate `Put`s are answered `QUOTA_EXCEEDED`
  ([ADR 0021 §2.14.1](../adr/0021-mailbox-write-permission.md#2141-caps-on-the-node-the-byte-cap-of-a-mailbox-the-commit-time-values-and-rules));
  a replacement lock-out at every node that takes the forged version, until the owner registers a version above it,
  which a forged version at the highest `u64` value leaves no room for at that node for as long as it keeps the
  record or its tombstone; the deletion of every blob not yet read, up to 64 named in one confirm; and, through the
  intro queue, the loss of the first messages of strangers, of the fallback messages of contacts and of the sibling
  grants of a rotation, which have no recovery in v1 (section 2.6). The lock-out at the highest version is an
  inference from the version rule and the tombstone of ADR 0021 §2.3.1, not a separate statement of the spec or of
  ADR 0012.
- *Closes it* (planned work, not built yet; [ADR 0012 §8, R17](../adr/0012-crypto-agility-and-pq-roadmap.md#8-residuals-and-abuse-cases)):
  the intro read and the intro confirm will carry a second signature by the device's own ML-DSA-87 key, whose hash its
  `DeviceList` entry lists (milestone M2.6b), and the mailbox registration, read and confirm will be signed under a
  hybrid mailbox key, with a dual `WK` proof on every Put (milestone M2.5a), all before Gate M2. What stays classical
  after milestone M2 is listed by the review of classical parts of milestone M2.11, and the crypto-agility review work
  (PQ-16), before Gate M5, re-reads it at each gate
  ([ADR 0012 §4, PQ-16](../adr/0012-crypto-agility-and-pq-roadmap.md#4-open-work)). Until that work is built the proofs
  stay `XEdDSA`: ADR 0012 §2.8 keeps the device authentication keys `XEdDSA`, and the QUIC post-quantum key-exchange
  work changes the transport, not these signatures
  ([ADR 0012 §1.3, row "Handle entries, mailbox proofs"](../adr/0012-crypto-agility-and-pq-roadmap.md#13-where-v1-is-exposed-inventory)).
  The residual was accepted on 2026-11-21.

**False identity conflict.**

- *Attacker:* the same attacker, against the contacts that pinned an account. Under the `AccountId` commitment a record
  of a pinned account that carries another PQ key hashes to another account and stays refused by every verifier
  ([ADR 0012 §10.6](../adr/0012-crypto-agility-and-pq-roadmap.md#106-dual-signatures-stage-q2), refusal order). One separate,
  classical-only function reads an `IdentityDoc` that names the pinned `AccountId`, carries the pinned classical key and
  a foreign PQ key, and checks its `XEdDSA` signature alone; it never checks the ML-DSA-87 signature, because its key is
  the one in question ([ADR 0012 §2.8, "Proof of an identity conflict"](../adr/0012-crypto-agility-and-pq-roadmap.md#28-signatures-stage-q2);
  [ADR 0011](../adr/0011-identity-signing-domains.md#which-keys-verify-the-identity-conflict-the-version-rule)).
  The attacker who derived the private key of the pinned classical key can sign such a record with an ML-DSA-87 key of
  its own, and every contact that pinned the account and reads it marks the account changed. The proof is built and
  runs when a contact is accepted (`crates/sdk/src/contacts/conflict.rs`, called from `accept.rs`), so this residual
  applies today. A client reads such a record in two places: the records that a first message carries, and the fetch that
  starts a session with a device. The first fetch of a send, an add or a confirmation refuses it as the document of
  another account and marks nothing.
- *Bound today:* the harm is availability. The record stays refused, the pinned PQ key is never replaced, and the proof
  yields no key to verify with or to pin, so nothing the attacker signs with its own ML-DSA-87 key passes a contact's
  checks ([ADR 0012 §10.6](../adr/0012-crypto-agility-and-pq-roadmap.md#106-dual-signatures-stage-q2)). Such a record also proves that
  the pinned classical key is broken, by a leak or by a quantum attacker, so every session that key authenticated is
  suspect: the block stays and nothing is re-pinned
  ([ADR 0012 §2.8](../adr/0012-crypto-agility-and-pq-roadmap.md#28-signatures-stage-q2)). A contact so marked stays marked until its user reconfirms the safety number, and
  sending to a verified contact so marked is blocked until then, and an account that was not accepted yet is not accepted
  until then. The attacker needs a quantum computer; a holder of the
  account's seed can make the same record, and then the conflict is true. Reading one such record costs a client at
  most one `XEdDSA` check and no ML-DSA-87 check. Pins:
  `a_record_signed_by_the_pinned_identity_key_with_another_pq_key_proves_a_conflict`,
  `a_forged_classical_signature_gives_no_proof`, `a_classical_signature_with_scalar_plus_l_gives_no_proof` and
  `a_record_with_another_identity_key_is_refused_before_any_signature`
  (`crates/crypto/src/identity_records/identity_conflict/tests.rs`).
  **The mark and the Verified bit are per device.** Both live in the profile of the device that set them, and the
  linking provisioning does not carry them: a contact that the existing device verified or marked changed is left out
  of the accepted correspondents it sends and only counted in its receipt, so a device linked later starts with that
  contact absent ([ADR 0025 §9.7, "The accepted correspondents"](../adr/0025-device-linking-bundle.md#97-provisioning-the-message-and-the-payload);
  [ADR 0025 §2.8.2](../adr/0025-device-linking-bundle.md#282-payload-layout)). An attacker who holds the classical
  identity key of such a contact, by a leak or a quantum computer, can open a session to the new device as a listed
  device of that contact (the first residual of this section); the new device shows the contact as new and unverified,
  and if the user accepts it there, the new device sends to it with no block and no warning of the change the other
  device knows about. The bound is that broken classical key and that acceptance by the user on the new device, which
  shows the contact unverified; the other devices keep their mark and their block.
  **A mark refuses an account that was not accepted yet.** On the device that holds the mark, an account that was marked
  changed before the user accepted it, the writer of an open message request for example, does not become an accepted
  correspondent, verified or not: the answer to its request, a first send and an add are refused before anything is
  sealed, so whoever holds its broken classical key gets no write grant, no text and no acknowledgement. The user compares
  the safety number and reconfirms it first, also for an account with no request, whose stored contact the app finds by
  the account bytes of the card or of the search entry; the number is computed from the stored contact, never from the
  claim, and a contact that is only held is neither accepted nor verified ([ADR 0021 §2.5](../adr/0021-mailbox-write-permission.md#25-the-write-permission-of-a-mailbox),
  "Who becomes an accepted correspondent"; [ADR 0025 §10, "Verification"](../adr/0025-device-linking-bundle.md#10-devices-the-user-steps)).
  The warning alone, with the text sent, is left only for an unverified contact that was accepted before the mark.
- *Closes it:* the false conflict needs no post-quantum root: the `AccountId` already commits to the PQ key, and what
  stays open is the classical signature that proves the conflict. Replacing that signature needs post-quantum
  authentication of the pinned classical key, which libsignal does not offer, so the crypto-agility review work (PQ-16),
  before Gate M5, records here at each gate whether libsignal upstream offers it
  ([ADR 0012 §4, PQ-16](../adr/0012-crypto-agility-and-pq-roadmap.md#4-open-work)). Until then a
  proof that also checked the ML-DSA-87 signature would check it under the key in question, so nothing in ADR 0012 closes
  it. The residual was accepted on 2026-11-07: a quantum forger of `XEdDSA` could raise a
  false conflict, which blocks a conversation and never adopts a key. The safety number covers the PQ key through the
  `AccountId`, so reconfirming it checks the pinned PQ key
  ([ADR 0025 §10, "Verification"](../adr/0025-device-linking-bundle.md#10-devices-the-user-steps)); that bounds this residual, it does not close
  it. For the per-device scope, the design work of the device-linking screens, before Gate M4, is the one that shows,
  on the linking screen, the count of contacts the provisioning did not carry (`correspondents_not_carried` of
  `ProvisioningReceipt`, `pigeon-sdk`) and asks the user to verify those contacts again on the new device; until that
  screen exists no client shows the count. Carrying the marks in the provisioning would change its format and the
  rule of ADR 0025 §9.7, and is not planned.

**MLS community credentials and device sessions stay classical.**

- *Attacker:* the same attacker, against a community. The MLS binding certificate of milestone M6 is signed by the
  classical identity key, and the leaf keys and sessions are classical; in v2 the certificate carries only the 32-byte
  `pq_key_hash`, because a per-leaf ML-DSA-87 signature would add about 4.6 MB to a 1 000-member Welcome
  ([ADR 0012 §2.8](../adr/0012-crypto-agility-and-pq-roadmap.md#28-signatures-stage-q2);
  [ADR 0006](../adr/0006-openmls-for-communities.md)). The attacker who derived a member's classical identity key can sign a binding
  certificate for a leaf of its own and so join or impersonate that member in a group that checks the classical
  certificate alone. A session opened as a listed device is the first residual of this section.
- *Bound today:* the attacker must hold a quantum computer, and no community code exists before M6. A community member
  is admitted by the group's own rules (an invitation, then a Welcome), so the attacker also needs an admission path.
- *Closes it:* the crypto-agility review work (PQ-16), before Gate M5, checks at each gate whether OpenMLS
  offers a post-quantum signature ciphersuite, and opens the adoption work in the next milestone when it does
  ([ADR 0012 §4, PQ-16](../adr/0012-crypto-agility-and-pq-roadmap.md#4-open-work)). PQ-9 (the MLS
  binding certificate v2, milestone M6) gives a post-quantum root to chain to, the 32-byte `pq_key_hash`, and does not
  close the residual on its own: the certificate stays signed by the classical identity key, so a quantum attacker who
  forges that key can still sign a certificate that carries the victim's `AccountId` and `pq_key_hash` next to a leaf of
  its own. A per-certificate ML-DSA signature is rejected on size
  ([ADR 0012 §2.8](../adr/0012-crypto-agility-and-pq-roadmap.md#28-signatures-stage-q2), R3). The security review of the
  credential binding (milestone M6) checks the certificate against this text. Until PQ-16 names adoption work that
  is built, the community and the session rows stay classical.

**Linking temporary identity.**

- *Attacker:* the same attacker, against a device linking. The new device makes a temporary identity that is classical
  only: its identifier is the v1 hash of a classical identity key, and the bundle it publishes carries no ML-DSA-87
  signature ([ADR 0025 §2.3](../adr/0025-device-linking-bundle.md#23-what-is-signed-and-by-which-key);
  [ADR 0025 §5, alternative 9](../adr/0025-device-linking-bundle.md#5-rejected-alternatives)). The read, close and
  confirm proofs of the linking mailbox are `XEdDSA` signatures
  ([ADR 0021 §2.7.1](../adr/0021-mailbox-write-permission.md#271-a-strangers-first-message-the-intro-queue-values-and-rules)).
  The bundle is public at the node for as long as the invitation lives. The attacker derives from it the private keys of
  the temporary identity and of the temporary device. Inside the invitation and its grace period
  ([ADR 0025 §9.1](../adr/0025-device-linking-bundle.md#91-the-values-of-one-linking)) it can close the invitation, read
  and delete the stored provisioning, or sign a second bundle under the same temporary identity with prekeys of its own.
- *Bound today:* the attacker must be active, hold a quantum computer and act inside that period. **Code not changed on
  its way:** the harm is availability. The fingerprint in the code covers every byte of the bundle, so the existing
  device refuses the second bundle
  ([ADR 0025 §9.6](../adr/0025-device-linking-bundle.md#96-the-existing-device-fetch-authentication-refusals), E4), and
  the seed stays confidential, because the provisioning is encrypted with PQXDH and the ML-KEM-1024 prekey of the genuine
  bundle ([ADR 0025 §3, T15](../adr/0025-device-linking-bundle.md#3-threat-table)). **Code changed on its way**
  (section 2.10): the changed code can name the second bundle, and it passes E4 and E5. The check code stops it, when the
  user compares all of it before sending: it is the first 80 bits of the fingerprint of the bundle
  ([ADR 0025 §9.3](../adr/0025-device-linking-bundle.md#93-fingerprint-invitation-code-check-code-account-number)), so
  the two devices show different codes (test
  `a_second_bundle_of_the_same_temporary_identity_shows_another_check_code`). The comparison of account numbers does not
  stop it: it comes after the seed was sent. To make a second bundle show the same check code takes a match on 80 bits
  while the new device shows its code (120 seconds): about 2^80 classical work, or about 2^40 calls of Grover's
  algorithm one after the other, each with a SHA-256 of the fingerprint
  ([ADR 0025 §3, T9](../adr/0025-device-linking-bundle.md#3-threat-table)). No post-quantum level is claimed for that
  comparison, nor for the account number. A user who does not compare the check code is the case of section 2.10, which
  needs no quantum computer.
- *Closes it:* planned work, not built yet: the temporary identity gets an ML-DSA-87 half and an id that commits to
  both keys, and the bundle and the close, confirm and temporary intro-read proofs carry both signatures (milestone
  M2.6b, before Gate M2). When it is built, an attacker with a quantum computer can no longer sign a second bundle or
  the proofs above under the temporary identity, because it cannot derive the ML-DSA-87 half. No planned work widens the check code or the account number, so a user who compares only part of the code stays the
  case of section 2.10. The crypto-agility review work (PQ-16), before Gate M5, re-reads this row at each gate
  ([ADR 0012 §4, PQ-16](../adr/0012-crypto-agility-and-pq-roadmap.md#4-open-work)). Until that work is built the
  temporary identity stays classical.

**Node keys stay classical.**

- *Attacker:* the same attacker, against a node. A node has one Ed25519 key per network instance; its `PeerId` is the
  identity multihash of that public key, so every peer that sees the `PeerId` holds the public key
  ([ADR 0034 §2.1](../adr/0034-node-peerid-proof-of-work.md#21-a-the-puzzle-the-nonce-puzzle-over-the-public-key);
  [ADR 0031 §7, R7](../adr/0031-node-key-at-rest.md#7-residuals)). The attacker derives the secret key from it and then
  signs as that node: it presents the node's `PeerId` and reuses its public 9-byte proof of work, signs capacity
  declarations for it ([ADR 0033 §2.3](../adr/0033-swarm-placement-capacity-and-loss.md#23-rule-b-the-signed-capacity-declaration)),
  signs rendezvous envelopes of a private network the node is a member of, and, once witnessed finality exists, signs
  witness votes and head messages with it ([ADR 0024](../adr/0024-witnessed-governance-finality.md), Proposed).
- *Bound today:* the attacker must hold a quantum computer. The `PeerId` and its proof of work are built; the declaration,
  the rendezvous record and the witness votes are not built yet; the `PeerId` stays the same across restarts, because the key behind it is kept in a sealed file ([ADR 0031](../adr/0031-node-key-at-rest.md)). As designed: an impersonated `PeerId` is the
  classical transport authentication of "Transport metadata" above, and content stays end-to-end encrypted. A forged
  declaration is clamped by the weight cap (`c * median`), a weight change is accepted once per `weight_period`, a forged
  weight holds for at most `weight_period` plus the skew, and a forged record locks the honest node out of its own
  readers for at most the skew plus `declaration_interval`; repeated forgeries keep a node at weight zero for as long as
  the attacker keeps signing, which costs that node's share and never changes stored data
  ([ADR 0033 §5.2, T12 and R8](../adr/0033-swarm-placement-capacity-and-loss.md#52-attacks-bounds-and-residuals)). A
  forged rendezvous envelope is the overwrite power of a member, one epoch at a time, and without the network key its
  value does not open for readers ([ADR 0010 §2.3.9](../adr/0010-rendezvous-on-amino.md#239-who-publishes-and-reads-from-which-identity-o2-and-the-insider-o3)).
  A derived witness key counts as a dishonest witness, so an attacker that derives more than `m(n)` keys of a counted
  set is outside assumption A-W and the safety of finality no longer holds
  ([ADR 0024 §2.1](../adr/0024-witnessed-governance-finality.md#21-quorum-and-assumption)); witnessed finality is planned
  on top of the dual node signature below, in the same milestone.
- *Closes it:* the per-network ML-DSA-87 node key and the dual node signature, milestone M3, before Gate M3 (planned
  work, not built yet; [ADR 0012 §8, R18](../adr/0012-crypto-agility-and-pq-roadmap.md#8-residuals-and-abuse-cases)).
  The capacity declaration moves to `format_version` `0x02`, signed by both keys, both required
  ([ADR 0033 §2.3](../adr/0033-swarm-placement-capacity-and-loss.md#23-rule-b-the-signed-capacity-declaration)); the
  rendezvous envelope gains an ML-DSA-87 signature, for which its padded size already keeps room; witness votes and
  head messages are signed by both keys. The ML-DSA-87 node key joins the `PeerId` through the dual node signature, not
  through the proof of work ([ADR 0034 §2.1](../adr/0034-node-peerid-proof-of-work.md#21-a-the-puzzle-the-nonce-puzzle-over-the-public-key)),
  and the sealed key file already reserves its kind ([ADR 0031 §5.2](../adr/0031-node-key-at-rest.md#52-the-sealed-key-file-one-format-for-every-kind)).
  The transport authentication by the `PeerId` stays classical after it, which is "Transport metadata" above and its
  crypto-agility review (PQ-16, before Gate M5).

### 2.13 The seed on the device, and a root-key compromise

**Where the seed is.** Every profile keeps the seed, sealed under the device's root key with AES-256-GCM. The
associated data names the account the profile is bound to, and after the tag the seed must derive that account. The
sealed record is stored inside `SQLCipher`, whose key the same root key wraps
([ADR 0001 §2.5, "The sealed seed"](../adr/0001-seed-and-identity-derivation.md#25-only-a-validated-seed-carries-seed-bytes);
[ADR 0002 §2.1.1](../adr/0002-password-kdf.md#211-local-key-protection-the-scheme-and-its-rules);
[ADR 0001 §2.7.2, invariant 2](../adr/0001-seed-and-identity-derivation.md#272-invariants-on-secrets-items-1-to-5)). The nonce of the seal is hedged with
the client hedge key `HK`, which is derived from the root key
([ADR 0013 §3.2](../adr/0013-randomness.md#32-the-hedged-derivation-decision-d3) and row 29 of its §3.3). So the seed
has two layers, and both rest on one secret: whoever holds the root key and the profile files opens both. The root key
is per profile, so the record of another profile does not open. On disk the root key exists only wrapped under the
password (Argon2id) and, at tiers T0 (the security chip of a Mac) and T1, the second factor
([ADR 0002 §2.1.2](../adr/0002-password-kdf.md#212-argon2id-parameters-and-crates);
[ADR 0008 §2.3](../adr/0008-keystore-second-factor.md#23-tiers-and-the-fallback-without-hardware)); in memory it
exists while the profile is unlocked. The seed itself is in clear in the UI layer of the desktop client (built;
it runs on Linux, and the target gate admits macOS, where no build is supported yet) while it is shown once at creation and while the user types it
([desktop client §5.1](desktop-client.md#51-residuals)).

**What a root-key compromise exposes.** With the root key and the profile files, an attacker opens the database and the
sealed seed, so it holds:

- The seed, and everything derived from it: the identity key and the ML-DSA-87 key, so the full authority over the
  account's records, with every power of a seed holder in section 2.6 (sign a `DeviceList`, publish bundles, revoke
  the honest devices, seal the account); the history key, so the account state and history in the swarms (not built yet); and every
  key that a later version derives from the same seed, such as a new history label
  ([ADR 0001 §2.1.1](../adr/0001-seed-and-identity-derivation.md#211-what-is-frozen-and-the-identity-the-seed-and-the-accountid);
  [ADR 0012 §10.2, row V1](../adr/0012-crypto-agility-and-pq-roadmap.md#102-registry-of-versioned-constructions)).
- Everything else in the database: the libsignal sessions, the MLS state, the device authentication key, the private
  prekeys, the mailbox keys, the write keys, the grants received and the local history
  ([ADR 0002 §2.1.1, "Local data" row](../adr/0002-password-kdf.md#211-local-key-protection-the-scheme-and-its-rules)).
- `HK`, so the hedged values that this profile makes later rest on the OS generator alone; values already made from
  fresh OS bytes stay unpredictable ([ADR 0013 §3.2](../adr/0013-randomness.md#32-the-hedged-derivation-decision-d3)).

It gives neither the password nor the factor, and it opens no other profile, because each has its own root key. The
exposure does not end: a password change re-wraps the same root key (section 2.2), and the seed and the identity
cannot be rotated in v1 ([ADR 0001 §2.5.2](../adr/0001-seed-and-identity-derivation.md#252-recovery)).

**Why this is accepted.**

1. Keeping the seed out of the profile would not narrow the exposure. The profile would then have to hold the identity
   key, the post-quantum key and the history key under the same root key, as the closing state does after it deletes
   the seed (not built yet), and the
   identity key alone is the full authority over the account's records (section 2.6). What the seed adds is the keys
   that a later version derives from it; against an attacker that already holds the identity key the account is lost
   either way, and the answer is the same (point 4). This point is an inference from the cited rules, not a sentence
   of the spec.
2. The design needs the seed on the device. A profile reopens with the password and the factor alone, without the user
   typing the seed again
   ([ADR 0001 §2.5, "The sealed seed"](../adr/0001-seed-and-identity-derivation.md#25-only-a-validated-seed-carries-seed-bytes)),
   and linking sends the seed from an existing device to the new one, because the identity and the history key are
   derived from it ([ADR 0025 §10, linking step 2](../adr/0025-device-linking-bundle.md#10-devices-the-user-steps)).
3. The seed is no weaker than any other local secret. The spec gives the local data one unlock, the root key
   ([ADR 0002 §2.1.1](../adr/0002-password-kdf.md#211-local-key-protection-the-scheme-and-its-rules)): on a copied disk it needs the password under
   Argon2id and, at T1, the factor (section 2.2;
   [ADR 0008 §2.12](../adr/0008-keystore-second-factor.md#212-same-user-malware-and-the-chip-threat-note));
   same-user malware needs what its tier leaves (section 2.3); an attacker who reads the memory of the unlocked
   process is out of scope (section 2.4).
4. A suspected exposure has a defined answer: the seed-exposure guidance (a new account with a new seed and every
   contact verified again, built in the desktop client; owned nodes and network administration reclaimed, not built
   yet) and the seal, which ends the account for every client and node that receives it (not built yet).

**Residual: none open.** That a root-key compromise is a compromise of the whole account, with a new account as the
only remedy, is by design ([ADR 0001 §2.5.2](../adr/0001-seed-and-identity-derivation.md#252-recovery)). No work closes it
in v1: the successor statement that would keep an identity across an exposure is kept out of v1 by decision
([ADR 0012 §10.4](../adr/0012-crypto-agility-and-pq-roadmap.md#104-what-forces-a-new-account)); its anchor is a commitment in the
`IdentityDoc` to an off-seed successor key ([ADR 0012 §10.4](../adr/0012-crypto-agility-and-pq-roadmap.md#104-what-forces-a-new-account)). The ways to reach the root key keep
their own entries: secret pages in swap or a hibernation image (section 2.2, narrowed by the locked fixed-length
blocks; the rest closes in milestones M5 and MPLAT), an old key-file copy with the old password (section 2.2, closed by the root-key and database-key
rotation work, milestone M2.10, before Gate M2), and the limits of each tier (section 2.3).

### 2.14 A mistyped or mis-copied seed, and the check letters

**Attacker.** None who attacks the protocol: a user who wrote the seed down wrongly, or who types it wrongly, and cannot find
the error among 64 characters. The harm is indirect and real. A recovery that finds no account and a paper-copy check that
says "does not match" leave 64 x 35 = 2240 single-character candidates and no tool. The user then concludes that the
account is lost, or looks for a "seed repair" or "seed checker" tool, and a phishing site that offers one collects the seed.
Whoever holds the seed controls the account (section 2.6), so this is a path to the seed thief, and it opens in the most
stressed moment of the account's life.

**What the design does about it.** Each display group of 4 characters carries one check letter, and a typed seed may include
the letters ([ADR 0001 §2.1.2](../adr/0001-seed-and-identity-derivation.md#212-the-seed-canonical-form-and-typed-input)):

- With letters, every group is checked on the device, from the typed text alone, before anything is derived and before any
  network call. The user is told which groups to retype, by number, and gives the seed to nobody. The error names no character
  and no expected letter.
- Every single wrong character in a group or in its letter is found, and so is a group written in another slot (the group
  number is part of the check). A swap of two adjacent characters of a group passes about 1 time in 600, and two wrong
  characters in one group about 1 time in 35. A random wrong text passes all 16 checks with probability 2^-82.7.
- What the letters miss, the recovery still catches: it needs the `IdentityDoc` of the derived account
  ([ADR 0001 §2.5.2](../adr/0001-seed-and-identity-derivation.md#252-recovery)).
- At creation, the confirmation accepts the asked group with or without its letter
  ([ADR 0001 §2.5.1](../adr/0001-seed-and-identity-derivation.md#251-the-seed-in-cratescrypto-api-display-confirmation-sealed-seed)),
  so a user who copies the group as shown does not lose the paper copy just written.

**What the letters do not change.**

- **No oracle on the stored seed.** The check reads the typed text only. It never compares a typed group with the stored
  seed, which would let an attacker with a few tries test the 16 groups one by one. The paper-copy check still compares the
  full `AccountId` and answers only "matches" or "does not match" ([ADR 0001 §2.5.2](../adr/0001-seed-and-identity-derivation.md#252-recovery)).
- **The letters are seed material, and they help an attacker very little.** Each letter is a function of its group, so the
  16 letters leak at most 82.7 of the 330.9 bits of the seed. The public `AccountId` is already a perfect offline verifier of
  any complete guess. An attacker with a copy that lacks k groups searches 2^(20.68 k) candidates against the `AccountId`;
  if it also held the letters of the missing groups that would be 2^(15.51 k), but each letter is written next to its group,
  so a copy that lacks a group normally lacks its letter too. This is why the letter sits next to its group and is not
  collected in a 17th group, which a photo of the last line would hand over for every missing group. The letters leave the
  crypto crate only in the one-time display text, and are never stored, logged, hashed or signed.
- **The 64-character form stays valid.** The letters are optional, because they are a public function of the seed and a
  mandatory form could only lock out a user who did not write them down. A user without letters gets no hint where the
  error is.
- **Phishing is not closed.** The letters remove the reason to look for a repair tool; they do not stop a user from typing
  the seed into a look-alike screen, which stays attack 5 of section 2.10.

**Residual: none open.** The detection is not complete (the probabilities above); the `IdentityDoc` check and the paper-copy
check catch the rest. The check letters are built in the crypto parser and display and in the CLI; every client that
shows the seed gets the same checked text, because the display is the one exit.

### 2.15 Tests of the claims: canaries and attacks that must fail

These are the security tests of the claims. The spec places them in the end-to-end harness (`e2e/README.md`). Of these items, flow F07 (`e2e/flows/f07_revoke_device/run.sh`) checks the refusal with `DENIED` of a `Put` signed with a revoked device's old write key (the same `Put` is accepted before the rotation) and that the revoked device's intro read and prekey batch are refused from the commit of the revoking list; the canary scan runs in the harness. An item marked *Not built* has no code for its surface or its bound yet, so its attack has no test; an unmarked item names a built surface, and this page does not claim that its attack runs in the harness.

- **Canaries (built):** known test passwords, seeds and keys are used. At the end their bytes are searched for on the nodes' disks, in their logs and in the traffic captured between containers. If they appear, the test fails.
- **Attacks that must fail:**
  - identity record with an old version or an invalid signature;
  - *Not built.* governance operation without quorum;
  - *Not built.* the previous owner acting after a reclaim; a change of administrators without an attestation, with an attestation from a non-member, from a stale head or for another account, or without the added account's consent; a conflicting pair of replacements in networks of one, two and three administrators (not built yet);
  - *Not built.* a history rewrite by a key that was once decisive, refused once the entry is final (not built yet);
  - *Not built.* a witness that votes for both siblings, unable to make both final under the witness quorum (not built yet);
  - *Not built.* a seed holder's entry that needs a sealed key, never final once the witnesses hold the seal (not built yet);
  - *Not built.* a stolen key's threshold-1 admissions, never witnesses in a network with two administrators or more (not built yet);
  - *Not built.* node without a certificate, or expelled, trying to get in, over TCP with `pnet` and over QUIC, on incoming and outgoing connections;
  - *Not built.* expelled node that keeps open connections: they are closed when the expulsion is applied, on both transports;
  - connection of a member over a transport that is not allowed: a private network denies every connection that is not plain TCP, incoming and outgoing, with no exception for members (QUIC, circuit relay, WebRTC, WebSocket, WebTransport, DNS names and any other address; `crates/node/src/private_network/tcp_address/tests.rs`, `crates/node/src/private_network/deny_gate/tests.rs`, `crates/node/tests/integration/private_network_gate.rs`). *Not built:* the exceptions for members (QUIC where the policy turns it on, circuit relay through a member relay) and the refusal of a relay that is not a member, with the certificate half of the gate;
  - *Not built.* flood of QUIC handshakes, with and without spoofed source IPs: the node keeps serving its members within the hardening values of [ADR 0009 §2.5](../adr/0009-data-plane.md#25-required-work-in-order-the-conditions-of-the-s7-verdict) row f (S7 measured no bound on libp2p-quic 0.14.0 as released);
  - starting the node with `SSLKEYLOGFILE` set;
  - reading a mailbox without its key;
  - a `Put` signed with the mailbox write key that a revoked own device holds, once a node holds registration version + 1 of that mailbox: `DENIED` (flow F07, [ADR 0021 §2.6.1](../adr/0021-mailbox-write-permission.md#261-revocation-of-the-permission-blocking-own-device-revoke-the-rotation-values-and-rules)), with the same `Put` accepted before the rotation as the control, and the old and the new private write keys, the mailbox keys and the seed found in no profile directory, node disk, log or captured traffic of the flow;
  - *Not built.* writing to a mailbox with a write key replaced after a block (blocking a contact is not built yet, [ADR 0021 §2.6.1](../adr/0021-mailbox-write-permission.md#261-revocation-of-the-permission-blocking-own-device-revoke-the-rotation-values-and-rules));
  - writing to a mailbox without a valid write proof: none, a proof by another key, for another mailbox or another blob, with a timestamp outside the replay window or at or below the confirm floor, or a replayed blob; registering a mailbox id whose key does not hash to it; a client request carrying the replica flag (refused), and a replicated `Put` or registration from a peer that is not an authenticated node of the mailbox's swarm; an intro write without a valid ticket of that node: none, expired, issued to another connection or for another device, used twice, or a read challenge presented as a ticket and a ticket presented as a read challenge; tickets past any of the intro limits; intro writes past the intro storage budget or past the per-queue byte cap or past one source prefix's share of 1/64 of the budget (also through many queues, and counted across the linking reserve) while contact writes and linking writes still succeed; a stranger's intro write drawing on the linking reserve; an unread intro blob still served after 30 days; a temporary linking queue opened or bound under a key whose hash is not its temporary id; a confirmed-digest set growing past `max_blobs_per_mailbox` entries; reading an intro queue with a revoked device key (ADR 0021);
  - a `Put` naming a contact's mailbox at a node the grant held does not name: nothing is `Put`, whatever card or target
    the send names. The fan-out that tells of a new grant and the answer to a contact
    that lost its grant reach the device through its intro queue; a grant whose node is not a canonical address, or that
    names another node or key at the held version, is dropped with a typed error and no log line
    ([ADR 0021 §2.16.1](../adr/0021-mailbox-write-permission.md#2161-where-a-put-goes-values-and-rules);
    `crates/sdk/src/profile/sessions/first_message/tests/sessions/synthesized_target.rs`, the fan-out tests of
    `crates/sdk/src/messenger/send/fanout/tests/`, `crates/sdk/src/messenger/rotation_run/tests/sealing.rs`
    and `crates/sdk/src/messenger/receiver/tests/intro_answer_counter.rs`);
  - draining the one-time prekeys above the limit: a requester past 10 per hour (burst 5) per target device, and all requesters past 200 per hour per target device, get the bundle without a one-time prekey, indistinguishable from an empty pool, and a requester over its limit does not use up the target's budget ([ADR 0014 §2.7](../adr/0014-identity-record-transport.md#27-one-time-prekey-rate-limit));
  - handing out one one-time prekey twice, replaying a captured one-time prekey batch (to the same node after a key was consumed, or to another node), or retrying a batch that was already applied;
  - a bundle or a prekey batch written by a revoked key, a standby key, a key not in the `DeviceList`, or with the signature of another device or account;
  - a `DeviceList` of a higher version that lists a revoked key again, in either order of arrival;
  - a revoked key still accepted after the revocation reached the node: the revocation carried by a list rejected for its version, by a higher list refused as `CONFLICT` or by an equal-version fork must refuse the key's bundle and prekey batch from the commit of that list, in either order of arrival ([ADR 0011 point 3](../adr/0011-identity-signing-domains.md#devicelist-keys-ids-and-the-merge), [ADR 0014 §2.4](../adr/0014-identity-record-transport.md#24-who-may-write));
  - a prekey batch with a bad key form that makes the node check a key form although the batch came from a peer without the device key, is stale, or is an identical retry ([ADR 0014 §2.5](../adr/0014-identity-record-transport.md#25-order-of-checks));
  - a record, bundle or prekey batch over its size cap (refused before decoding), or with a lower or equal version;
  - "resurrecting" a revoked device through a merge, or across a tombstone compaction
    ([ADR 0011 point 7.5](../adr/0011-identity-signing-domains.md#devicelist-keys-ids-and-the-merge)): a newer list that
    drops a tombstone without raising the floor, that lowers the floor or the `compacted_count`, or that lists a
    compacted key again under its old `added_at`, and a rollback to a list from before the checkpoint, at a node, a
    contact and an owner device;
  - *Not built.* any record, bundle, prekey batch or intro write for a sealed account, and a message from one, in either order of arrival; a seal for another account or under other keys; a `SEALED` answer without a verifying seal taken as proof;
  - *Not built.* a governance operation by a sealed administrator after the checkpoint that lists its seal; a seal used to displace or invalidate a quorum-signed spine entry; an entry that needs the sealed key and omits the seal made final after the seal reached the witnesses;
  - *Not built.* a seal notice from a revoked sealing device that does not arrive, also when the revocation exists only inside first-message records; a seal delivered only to the owner's devices that stays unpublished; a network shown frozen or delivered on the word of one gateway.

## 3. Custom constructions that need external review

Custom constructions, although based on standard primitives, that require external review:

- derivation of the identity from the seed, with the `AccountId` hash over both identity keys (ADR 0001 §2.9);
- combination of password and factor;
- governance log (not built);
- binding between the MLS credential and the libsignal identity (not built);
- `DeviceList` merging, with tombstone compaction: a signed checkpoint floor (ADR 0011 §2.6.1);
- the membership gate of private networks, on every transport (ADR 0003): its deny half is built, its certificate half is not built;
- the derivations of the hardware second factor (`pigeon.factor.*`, ADR 0008);
- the sealed rendezvous record of private networks (ADR 0010) (not built);
- the network scope of a client connection, the empty set of stores with the moments at which a refusal leaves, and the refusal from memory, which answer for a network that a node does not serve ([ADR 0038](../adr/0038-client-access-to-the-networks-of-a-node.md)) (built);
- the proof of an account on a connection (`pigeon.network-access.v1`), the membership check and the members table in memory, which decide who reaches the directory and the intro queues of a private network ([ADR 0039](../adr/0039-account-proof-on-a-private-connection.md)) (built on the node, the proof in the client library too);
- the crypto-agility migration rules ([ADR 0012 §10.1 to §10.4](../adr/0012-crypto-agility-and-pq-roadmap.md#101-rules-ag1-to-ag9)) and the post-quantum community layer, Track B, the fallback used only if a gate of the Track A hybrid suite fails ([ADR 0012 §2.7](../adr/0012-crypto-agility-and-pq-roadmap.md#27-communities-stage-q1); the community layer is not built), both flagged in ADR 0012;
- the mailbox access control: the self-certifying mailbox id, the registration record, the write proof, the write grants
  and the intro tickets, designed in [ADR 0021](../adr/0021-mailbox-write-permission.md) (Accepted (design)) and named in
  the storage-abuse risk of section 3.1;
- the temporary bundle, code, provisioning and answer of device linking, specified in
  [ADR 0025](../adr/0025-device-linking-bundle.md) (Accepted; section 2.11 above), and its section for private networks
  (ADR 0026, Accepted) (not built);
- the node ownership attestation of node reclaim and administrator replacement: a new object signed by a member node's
  per-network key, proposed in [ADR 0023](../adr/0023-node-reclaim-and-administrator-replacement.md) (section 2.6 above)
  (not built yet);
- the administrator consent of node reclaim and administrator replacement: a new identity-key signing domain, proposed in
  [ADR 0023](../adr/0023-node-reclaim-and-administrator-replacement.md) (section 2.6 above) (not built yet);
- the reclaim code of node reclaim and administrator replacement, proposed in
  [ADR 0023](../adr/0023-node-reclaim-and-administrator-replacement.md) (section 2.6 above). Not built yet: the
  first-start code and the reclaim code are secrets of one kind, shown once on a terminal of the host and never written,
  with their verifier or a redemption, to any log or error text; the work is planned for milestone M3;
- the proof of an identity conflict: a reader of a conflicting `IdentityDoc` that rests on the classical signature alone,
  the accepted exception to the rule that a verifier requires both signatures
  ([ADR 0012 §2.8, "Proof of an identity conflict"](../adr/0012-crypto-agility-and-pq-roadmap.md#28-signatures-stage-q2);
  its checks in [ADR 0011](../adr/0011-identity-signing-domains.md#which-keys-verify-the-identity-conflict-the-version-rule); its residual is
  "False identity conflict" in section 2.12);
- the record tags and the keyed record-set sum of the client store: two HKDF labels of the database key, an HMAC-SHA256
  tag per record and an additive keyed sum of those tags mod 2^256, checked at every read and at every open
  ([ADR 0002 §2.12](../adr/0002-password-kdf.md#212-record-tags-and-the-record-set-sum), with its checklist);
- the dual signature of the identity records: an `XEdDSA` and an ML-DSA-87 signature over the same domain-separated
  bytes, both required ([ADR 0012 §2.8 and §10.6](../adr/0012-crypto-agility-and-pq-roadmap.md));
- the short device fingerprint: a labelled SHA-256 of the device key cut to 80 bits, for display only (ADR 0001 §2.10);
- the safety number: libsignal's `Fingerprint` with the `AccountId` as identifier, so that it covers the ML-DSA-87 key
  (ADR 0001 §2.11);
- the bound reply session CB1: a device signature inside the first message over the session base key and both devices
  (ADR 0011 §2.6.3);
- the hybrid device proof ([ADR 0032](../adr/0032-device-auth-pq-signature.md), Accepted; checklist in its section 7)
  (not built): a per-device ML-DSA-87 key drawn at random and kept in a sealed record, the hash of that key in the
  device's `DeviceList` entry and the join with the hash as a component (a held key relisted under another hash joins to
  revoked), the dual device proof (`XEdDSA` and ML-DSA-87, both required) on the CB1 binding, the device bundle, the
  one-time prekey batch, the intro read and confirm and the history request, and its one verifier in both forms, the
  one call and the two-stage form of the history request; for the intro read, the node picks the form from the owner of
  the queue in its own state, never from the request ([ADR 0032 §4.3 and §4.4](../adr/0032-device-auth-pq-signature.md#43-the-one-verifier-in-order));
- the hedged derivation of random values: HKDF over operating-system random bytes and a secret (ADR 0013 §3.2);
- the encrypted history format: HKDF subkeys of the history key, AES-256-GCM in a STREAM chunk layout and its header
  (ADR 0019, Accepted on 2026-12-05 after the review of its section 5 checklist against `crates/crypto/src/history`,
  recorded in [ADR 0019 §5](../adr/0019-encrypted-history-format.md#5-review-checklist-of-the-custom-construction)),
  and its padding scheme and access rule, amended on 2026-12-10
  ([ADR 0019 §2.11](../adr/0019-encrypted-history-format.md#211-padding-a-rule-of-the-format-and-its-scheme) and
  [§2.10](../adr/0019-encrypted-history-format.md#210-who-can-decrypt-and-what-a-swarm-node-sees)), Accepted on
  2026-12-10 after an independent review of the same checklist on the final text;
- the account seal, an identity-signed retirement of an account: its record, absorbing rule and propagation, and its
  governance side entry ([ADR 0022](../adr/0022-account-seal.md); section 2.6 above, "What a seal does and does not
  do"); Accepted for sections 2.1 to 2.7 and 2.9; section 2.8 and the witness-dependent rules stand only with ADR 0024
  (Proposed) (not built);
- the witnessed finality of the governance log: witness votes and head messages signed by node keys (ADR 0024, Proposed)
  (not built);
- the node `PeerId` proof of work: a labelled SHA-256 over the node's Ed25519 key and a nonce, the proof stream, the order of its checks and its difficulty floor ([ADR 0034](../adr/0034-node-peerid-proof-of-work.md), checklist in its section 4.6; residuals R1 to R4 and Q1 in its section 4.7) (built, `pigeon_crypto::node_pow`; the DHT-only class of its section 2.4 is not);
- the operator-key seal of node secrets: a sealed key file layout, its AAD and its nonce rule over the AES-256-GCM of `pigeon-crypto`, and the start rules ([ADR 0031](../adr/0031-node-key-at-rest.md), checklist in its section 6; residuals R1 to R7 in its section 7) (the node secret and the identity seed are built, and the `pnet` key is built and loaded from its sealed file; no shipped program writes that file yet);
- the listen key of the call-signal path: a proof over a challenge under its own signing domain (ADR 0015, Proposed)
  (not built);
- the capacity declaration, the random-block challenge and the weighted placement of swarms: a node-signed record of
  the quota a node offers, a domain-separated hash over a fresh nonce and a whole block, and a deterministic weighted
  score with a correction pass and a diversity filter
  ([ADR 0033](../adr/0033-swarm-placement-capacity-and-loss.md), Accepted; its checklist is its section 5.1) (not
  built).
- the history synchronisation and its access protocol ([ADR 0035](../adr/0035-history-synchronisation.md), Accepted on
  2026-12-10 after an independent review of its checklists on the final text) (not built): at the object level the
  locator derivation, the root counter with its per-device ratchet and the state join of two roots, and the payload
  schema with the split of a large payload
  ([ADR 0035 §4.1](../adr/0035-history-synchronisation.md#41-checklist)); at the node side the history request and its
  hybrid device proof, the identity-signed delete, the `DeviceList` fetch rule, the replica rule for stored proofs and
  the seal paths ([ADR 0035 §4.3](../adr/0035-history-synchronisation.md#43-checklist-of-the-node-side-rules-e-f-and-h));
- the block proofs and the manifest of the data plane: which neighbour hashes prove a block, and the object root over
  the manifest ([ADR 0009 section 2.1](../adr/0009-data-plane.md#21-the-protocol)), and the request and answer that
  carry them ([ADR 0009 section 2.9](../adr/0009-data-plane.md#29-the-block-protocol-request-answer-and-download)),
  and the file in which a node keeps the proof of each block that it stores
  ([ADR 0009 section 2.10](../adr/0009-data-plane.md#210-objects-of-a-node)), and the charge of what a node serves to
  three keys: the peer, its source prefix or the forwarded paths, and the network (built);
- member-node forwarding: two streams joined at a third node, with the libp2p TLS handshake between the two ends inside
  them, a 40-byte frame that opens each hop and an opening frame inside the end-to-end channel
  ([ADR 0040](../adr/0040-member-node-forwarding.md), Accepted; its checklist is its section 4.1)
  (built);
- the circuit relay of the public network: the vendored `libp2p-relay` with the changes of its `PIGEON-PATCH.md`
  (built), the closed list of protocols on a relayed connection, which are the node proof, `identify` and hole punching
  (built), the rule that a node pays for its relay streams with its own bulk places (built), and the wrapper around the
  released `libp2p-dcutr`: one instance for each circuit, its address rules, and the direction rule of
  [ADR 0034 §2.4](../adr/0034-node-peerid-proof-of-work.md#24-d-where-the-proof-travels-and-when-a-peer-checks-it)
  (built).

The checklist of the node ownership attestation, the administrator consent and the reclaim code is
[ADR 0023 §2.8](../adr/0023-node-reclaim-and-administrator-replacement.md#28-custom-construction-checklist-the-attestation-the-consent-and-the-reclaim-code).
ADR 0023 is **Proposed** and nothing in it is implemented.

Section 2.2 summarises the bound of the record tags and the record-set sum, which [ADR 0002 §2.12](../adr/0002-password-kdf.md#212-record-tags-and-the-record-set-sum) states; inside one session, an older whole value of a
record put back while the app runs can be read until the next open, which refuses the file.

### 3.1 Risks and points to verify

A bullet that begins *Not built* is about a surface with no code yet.

- libsignal is not published on crates.io: it is used as a git dependency pinned by tag, its API changes without notice and Signal does not support external uses. That is why it is isolated in `crypto`.
- Node keys at rest ([ADR 0031](../adr/0031-node-key-at-rest.md)), built for the node secret and the identity seed: a copy of the data directory alone yields no key (section 2.8), and the node refuses every file that does not open, so a wrong operator key never makes a second identity. Points to verify: the operator key file is the one secret outside SQLCipher and outside the data directory (a host-level backup that holds both has the key, [R2](../adr/0031-node-key-at-rest.md#7-residuals)); a writer of the data directory can put back an older sealed file, which holds the same key and so is no new key ([R3](../adr/0031-node-key-at-rest.md#7-residuals)); the libp2p `Keypair` that the swarm holds is a plain Ed25519 key in process memory with transient copies (R4, the bans of section 5.5 and the `ed25519-dalek` feature row of `deny.toml` keep the node from adding more); the key behind the `PeerId` is classical (section 2.12, "Node keys stay classical", [R7](../adr/0031-node-key-at-rest.md#7-residuals)).
- *Built for the node connection.* Sybil in the public network: the proof of work in the node `PeerId` (a client `PeerId` carries none, [ADR 0018 §11](../adr/0018-client-peer-id.md#11-the-decided-row-of-the-spec-no-proof-of-work-for-client-peerids)) only makes the attack more expensive, it does not prevent it. What the node checks: on every connection of the public instance, before any stream, the remote `PeerId` must be a canonical Ed25519 key that is not of small order; a peer then gets node protocols only after the 9-byte proof on `/pigeon/node-proof/1` verifies for that key at the accepted difficulty, on that connection. An inbound connection whose first stream is a client protocol is a client-class connection: it is never asked for a proof, gets only the client protocols, and holds no replica treatment or request-rate exemption. Every other connection without a verified proof is closed at the deadline (5 s by default, 1 to 30 s from the establishment of the connection), or at once on a refusal. The DHT-only class is not built. The cost per identity at the decided floor, on one core and on one GPU, is in [ADR 0034 §4.1](../adr/0034-node-peerid-proof-of-work.md#41-the-sybil-bound-cost-per-identity-at-the-decided-difficulty) (residual R1 there).
- *Not built.* Encrypted history and its synchronisation ([ADR 0019](../adr/0019-encrypted-history-format.md),
  [ADR 0035](../adr/0035-history-synchronisation.md)): a device recovered from the seed has no earlier state and trusts
  the first root it reads, bounded by the answers of `m = min(3, holders)` distinct holders (ADR 0019 O3,
  [ADR 0035 §4.2, R1](../adr/0035-history-synchronisation.md#42-residuals)); a node can withhold a root or serve a stale
  one but cannot forge, merge, remove or lower it, and a client cannot prove the freshness of what a node serves
  ([ADR 0035 §4.2, R3](../adr/0035-history-synchronisation.md#42-residuals)). The reviewer checks the join of roots and
  the access rule of the node side against both.
- *Not built.* The account seal ([ADR 0022](../adr/0022-account-seal.md)): a verifier that the seal never reaches keeps
  trusting the account, HIGH and inherent ([ADR 0022 §4, R1](../adr/0022-account-seal.md#residual-risks); section 2.6,
  "A verifier that never receives the seal"). The reviewer checks that every propagation path of ADR 0022 §2.7 is
  built and that the absorbing rule holds on each record path.
- *Not built.* The hybrid device proof ([ADR 0032](../adr/0032-device-auth-pq-signature.md)) puts the unaudited `ml-dsa`
  verifier on six more paths (the CB1 binding, the device bundle, the one-time prekey batch, the intro read and confirm
  and the history request); a verifier defect is a denial of service on each
  ([ADR 0012 §8, R7](../adr/0012-crypto-agility-and-pq-roadmap.md#8-residuals-and-abuse-cases)). The reviewer checks
  that every carrier calls the one verifier of ADR 0032 §4.3, that the two-stage form never authorises on stage 1, and
  that the intro read takes its form from the queue owner.
- The rendezvous point depends on the IPFS DHT (Amino) and on its standard bootstrap list; this part is not built. The dependence is mitigated by the peer cache and the addresses in public invitations, which are built, and by mDNS and the Mainline plan B (ADR 0010), which are not. No piece is ours and none is a single point of failure.
- *Not built.* The rendezvous records of the public network let anyone enumerate the reachable public nodes. This is accepted, because they are public by definition. Those of private networks cannot be enumerated by reading them, but the DHT servers that store a slot see the IPs that publish and read it (ADR 0010 O2, decided in §2.3.9: the IP stays visible; a member can overwrite or freeze a slot one epoch at a time until it is expelled).
- *Not built.* Correlated failure of swarm nodes: with `k` copies on distinct nodes and `n` of `N` nodes failing together, an object is lost with probability `C(n,k) / C(N,k)`. For `N = 32`, `k = 8`: 0.12 % at `n = 16`, 1.2 % at `n = 20`, 7.0 % at `n = 24` and 29.5 % at `n = 28`; for `N = 16`, `k = 8`, `n = 12`: 3.8 %. A network that wants fewer losses sets a larger `k` in its policy (`k = 16` gives 0.12 % at 24 of 32, at twice the storage); erasure coding is deferred. A lost object is unavailable, never declared lost, and only a device that holds it recovers it ([ADR 0033 §2.6 and §2.8](../adr/0033-swarm-placement-capacity-and-loss.md)).
- *Not built.* Full replication in small networks multiplies storage by N. Quotas limit it, and the partial replica is visible in the UI.
- Storage abuse in the public network: mitigated with quotas, request limits and a cryptographic write permission per mailbox (ADR 0021, Accepted (design)): a node stores a blob in a mailbox only with a signature by that mailbox's write key, which only the correspondents the owner accepted hold, and strangers reach a device only through its intro queue, one blob per single-use ticket under a rate limit. The scheme is a custom construction (section 3). Intro blobs have a storage budget of their own, so they never take the mailbox quota. Residuals: a correspondent who leaks the write key or spams with it (one shared key per mailbox, so the spammer cannot be singled out; the owner has no action yet that rotates the key against it, because blocking a contact and resetting a mailbox are not built, [ADR 0021 §2.6.1](../adr/0021-mailbox-write-permission.md#261-revocation-of-the-permission-blocking-own-device-revoke-the-rotation-values-and-rules), with their closer in milestone M2.7, before Gate M2; today the only rotation follows an own-device revoke); an attacker with many source prefixes who uses up a device's intro limit for up to an hour, or fills a node's intro storage budget through queues it never reads (the number of source prefixes this takes, with and without node restarts, is in section 2.9, "Intro queue flood"), so real strangers, and contacts that lost their write key, cannot reach any device through that node; each such blob lasts at most 30 days (the intro expiry), so the fill lasts only while the attacker keeps writing within the limits (contacts with a valid key are not affected in storage, linking keeps its reserve, and all share the node-wide connection limits); a node in two networks that copies a registration and its blobs across them (no network is bound into either; bridge nodes are not built).
- The identity is the same in all its networks, so whoever shares two networks with you can correlate them (accepted). A username published in several networks makes that link human-readable; publication is per network and off by default (built, [ADR 0030](../adr/0030-usernames.md); [threat model §2](#2-attacker-classes)). The client library names the network at every connection and has no default one. Not built: in the desktop client, the choice of the network to publish in; it names the public one.
- Usernames (the record, the node limits and the sdk calls are built, [ADR 0030](../adr/0030-usernames.md); the desktop client's names step, search by name, trust chip, safety number and marks for a name that several accounts share are built and run on Linux; a contact can still take the name of another contact, and a person who does not read the marks can write to it, section 2.1): the 80-bit suffix of `name#SUFFIX` makes a deliberate full-handle collision impractical for a classical attacker. Against a classical attacker the remaining risk is display: clients show the bare name when they see no duplicate, so an impersonator in a network where the real owner did not publish a handle appears as plain `alice`. Mitigations: every unverified account is labelled unverified, contacts are pinned by `AccountId`, links, QR codes and invitations carry the `AccountId`, and the safety number is the verification (the command line stores a new contact unverified and prints its safety number; the desktop client shows a new contact as "Not verified", in the head of its chat too, and compares the safety number on its details). The collision bound and the verification hold only against a classical attacker; an attacker with a quantum computer who derives the victim's classical identity key still cannot sign `HandleEntry` records as the victim, because each also needs the ML-DSA-87 signature, see [threat model §2.12](#212-an-attacker-with-a-quantum-computer-open-residuals). The bare name is not unique by design: a name key lists several accounts.
- **Private networks on one node (client side)** ([ADR 0038](../adr/0038-client-access-to-the-networks-of-a-node.md)). A node shows its clients one endpoint for all its networks: one address and one `PeerId`. The per-network `PeerId`s hide the node from outsiders, not from members: every member of a private network who knows the client endpoint of a node knows the same endpoint in the public network, and members of two networks can tell that one node serves both. The network paths also show it: same address, same times. An outsider who knows the id of a network (it is in the clear in the `IdentityDoc` of its members) and asks a node for it gets the same answer, no earlier than the same moment, whether the node serves it or not. Somebody who holds no key and no token of the network is refused from the memory of the node, so the writes of its members do not delay the refusal. A busy node answers late for every id alike, in steps of 50 ms. What anybody can still see is how busy the node is: a write in the public network waits for the same disk. The host sees everything; a copy of the data directory names each network by the SHA-256 of its id, which anyone who has the id can compute. A network with no running private instance is not served to clients either. Built: the network of a connection, the stores of each network, the empty set and the earliest moment of a refusal. A client reaches the directory and the intro queues of a private network only with a proof of an account that the owner added, made by an active device key of it ([ADR 0039](../adr/0039-account-proof-on-a-private-connection.md)); the client library makes that proof on each connection of class N to a private network, after the handshake proved the node of the address, and closes a connection whose network or proof gets no answer or a refusal, with no request to another network in its place. In a private network the node of a class N connection learns the account and the device that ask, with each record, username and contact they look up. This includes the nodes that a contact card names: a node need not belong to the network to be asked for it, so whoever runs one learns who adds the card. The reviewer checks that a grant is read from the file and never from the memory, and that every commit that was tried is followed by a new read of the account. The reviewer also checks that no answer comes from anywhere but a set of stores, that no file of a private network is opened, read or locked for a request before a key, a token or a member account of it was shown, and that no answer but a success leaves before the 50 ms.
- *Not built.* The web is less secure: the origin that serves the code could modify it. This is marked in the UI, and the recommendation is to serve a reproducible bundle from a trusted origin.
- *Not built.* Dioxus is less mature than React: compensated with our own components and with tests on the web version.
- *Not built.* With QUIC turned on, a private network lets anyone who scans the node see its PeerId in that network, stable even if it changes IP, and that it is libp2p, although not which network it is; the same port on TCP and UDP gives away a Pigeon private node. A network that does not accept this leaves QUIC turned off.
- Each incoming QUIC handshake costs asymmetric cryptography before the node can reject it, and libp2p's connection limits only act after that cost. The node starts none for a source that has not shown that it receives at its address (Retry, in the vendored libp2p-quic), so a spoofed IP costs it one short answer. Handshakes from real addresses are bounded by the firewall rule of the node guide, which the owner loads on the host: a limit per source, on QUIC Initials only (not on UDP packets in general: a member's own traffic would hit it), which a sender on the same machine can pass (section 2.9). QUIC handshakes have slots of their own, so a flood takes no TCP slot (section 2.9, "QUIC Initial flood"). That is why QUIC is off by default in private networks (ADR 0003 §6 q2).
- *Not built.* A node that was disconnected when the `pnet` key was rotated cannot use TCP with `pnet`: it can only catch up over QUIC with admitted nodes or, with QUIC turned off, outside the network.
- If `SSLKEYLOGFILE` is set, the released TLS stack of libp2p writes the secrets of its TCP and QUIC sessions to disk. The copy that Pigeon builds installs no key log, and the node refuses to start if the variable is set.
- libp2p does not prevent two networks from listening on the same TCP port: the node's port registry prevents it.
- *Not built.* A wrong `pnet` key gives no recognizable error: the invitation carries the fingerprint of the key so that the node can say "wrong network key".
- *Not built.* The WebRTC-direct server of rust-libp2p is alpha (`libp2p-webrtc 0.10.0-alpha`) and depends on a line of webrtc-rs that upstream no longer recommends. The web version depends on the test with a real browser.
- "Audited crypto" is true for libsignal. OpenMLS is not built. For OpenMLS only the protocol core was audited (SRLabs, report of March 2026, code up to the commit of 22 October 2025); the crypto provider, the storage provider and Pigeon's credential binding were not ([ADR 0006 §2.5](../adr/0006-openmls-for-communities.md#25-wording-of-the-audit-claim)). Documents and the UI say so.
- *Not built.* Amino servers (go-libp2p-kad-dht) accept `PUT_VALUE` only under `/ipns` and `/pk` and limit an IPNS record to 10 240 bytes. The private rendezvous record is a sealed IPNS record; any member can overwrite or freeze a slot, one epoch at a time, until it is expelled; it is published from a dedicated Amino swarm per network and session with a fresh random key, and its IP is visible to the servers (ADR 0010 §2.3.9, O2 decided). Nothing is known yet about our own records' replication or read latency on the real network; the test that measures them (S8b) is approved with conditions and not run yet ([ADR 0010](../adr/0010-rendezvous-on-amino.md), O5).
- Under 1% loss a data-plane transfer from one node over TCP, the default of public and private networks (with `pnet` there), has the speed of one TCP stream (0.98×) and misses the 2× criterion, because a download uses one connection to a node. The speed grows with the number of connections: to one node 2 give 1.85 to 2.1×, 3 give 3.0 to 3.1× and 4 give 3.9× (measured, [ADR 0009 §2.2](../adr/0009-data-plane.md#22-transport-per-network); the node opens one), and from three nodes S7 measured 3.5× with `pnet`. An owner with such a line names several nodes that hold the object. This costs speed only; no limit on this page depends on it. The pass on QUIC (2.0 to 2.1×) is marginal, and QUIC is not the default surface until the M5 distributed DoS run ([ADR 0003 §6.1](../adr/0003-private-network-transport.md#61-quic-stays-off-by-default-until-the-m5-distributed-dos-run); usability, INFO).
- *Not built.* The desktop e2e driver (`wdio-dioxus-embedded-driver`) is an unauthenticated JavaScript-execution endpoint. It lives only in a separate test crate that cannot compile in release builds, and a guard keeps it out of product crates (not built yet, ADR 0007).
- The hardware second factor is bound to the device, not to the application. With a password, the factor needs no user presence, so malware running as the same user can ask the chip for it and is stopped only by the password. In the no-password mode (desktop, Touch ID or Windows Hello enforced by the hardware key) the chip answers only after the user approves; that mode is not built yet. An unencrypted Secret Service collection reduces T1 to T2, and any process of the same user can read the T1 item (ADR 0008 §2.3 rule 7, §2.12). On Linux the T1 value crosses the local session bus unencrypted (plain Secret Service session) at set-up and at each unlock, and unwiped copies in the buffers of the client and of the bus daemon can reach swap or a hibernation image; another user cannot read it, and on a disk stolen without full-disk encryption such a copy can reduce T1 to T2, never below (residual accepted 2026-11-04, ADR 0008 §2.3 rule 7 (b)). Each tier is described in section 2.3. T0 is built on macOS (ADR 0008 §2.2): macOS 26 is the documented minimum, macOS 27.3.1 is the version it was tested on, and a macOS upgrade and a second Mac were not tested. Windows and Linux T0 are designs that were not run (not built yet, S6).

## 4. Change log

Each row records a change to this page. The page still makes no decisions; the decisions stay in the linked sections.

| Date | Source | Change |
|---|---|---|
| 2026-11-07 | ADR 0023 (old section 7, row F8) | Section 2.6: paragraphs on node reclaim and administrator replacement added at its end (what each does and does not do, and residuals R1, R5, R7, R10 and R11), restating ADR 0023 (Proposed). Section 4 (this change log) added. No other text changed |
| 2026-11-07 | [ADR 0023 §2.8](../adr/0023-node-reclaim-and-administrator-replacement.md#28-custom-construction-checklist-the-attestation-the-consent-and-the-reclaim-code) | Section 3: the three ADR 0023 custom constructions (node ownership attestation, administrator consent, reclaim code) listed with their ADR anchors and review state. Section 2.6: the Q1 clause names the ADR 0023 §2.5 item 5 exception for the user's own new local account; two lines rewrapped to the page width. No other text changed |
| 2026-11-07 | [ADR 0011 §2.6](../adr/0011-identity-signing-domains.md#26-the-identity-records-and-the-first-message) | Sections 2.6 and 2.8: the link text of every citation of a numbered point of ADR 0011 §2.6 names its list (merge list). No other text changed |
| 2026-11-07 | [ADR 0012 §2.8](../adr/0012-crypto-agility-and-pq-roadmap.md#28-signatures-stage-q2) | Section 2.12 added: three post-quantum residuals (active impersonation of a device session, trust on first use of identity records, transport metadata), in the form of section 2.9, restating ADR 0012 (§1.3, §2.4, §2.6, §2.8, §2.10, §4, §5 and §7) and the CB1 binding of ADR 0011 §2.6, with the roadmap cards PQ-7 and PQ-18. Section 2.6: the paragraph "The remedy is a new account" no longer names a planned guided move to a new account or says its steps are not yet in the spec; it states, as [ADR 0012 §2.4](../adr/0012-crypto-agility-and-pq-roadmap.md#24-what-forces-a-new-account) does, that v1 has no such flow and moves no account. No other text changed |
| 2026-11-07 | [ADR 0012 §2.8](../adr/0012-crypto-agility-and-pq-roadmap.md#28-signatures-stage-q2) | Section 2.1: the squatter row states that what the attacker cannot do holds only against a classical attacker, and points to section 2.12 for an attacker with a quantum computer, as the row of the design document now does. No other text changed |
| 2026-11-08 | [ADR 0021 §2.0](../adr/0021-mailbox-write-permission.md#20-the-node-and-its-mailboxes-the-head-rules) | Section 2.9, "QUIC Initial flood", "Bound today": the public network no longer exposes a QUIC port by default; the bound for an owner who turns QUIC on is the residual of section 2.9, with its numbers, acceptance pending. No other text changed |
| 2026-11-08 | [ADR 0021 §2.0](../adr/0021-mailbox-write-permission.md#20-the-node-and-its-mailboxes-the-head-rules) | Section 2.9, "QUIC Initial flood": the residual of section 2.9 ("Residual, QUIC listener turned on by its owner") was accepted; its marker now gives the date 2026-11-08. The accepted text is unchanged |
| 2026-11-08 | [ADR 0021 §2.0](../adr/0021-mailbox-write-permission.md#20-the-node-and-its-mailboxes-the-head-rules) | Section 2.9, "Stream count": the node's inbound stream cap (16 per protocol, validated 1 to 99), the codec bound that a request is read before the rate check (by constant name, not 64 KiB), that the cap bounds streams and not memory, and the log summary; the page cites the spec |
| 2026-11-08 | [ADR 0021 §2.0](../adr/0021-mailbox-write-permission.md#20-the-node-and-its-mailboxes-the-head-rules) | Section 2.9, "Handshake pool and established slots": the residual in numbers, acceptance pending, the established-slot and IPv6 /48 and 6to4 cases, one closer set (the two cards of slice M2.1) |
| 2026-11-08 | [ADR 0021 §2.0](../adr/0021-mailbox-write-permission.md#20-the-node-and-its-mailboxes-the-head-rules) | Section 2.9, "Handshake pool and established slots": the residual of section 2.9 ("Residual, half-open and established connections") was accepted; its marker now gives the date 2026-11-08. The accepted text is unchanged |
| 2026-11-08 | [ADR 0012 §1.3](../adr/0012-crypto-agility-and-pq-roadmap.md#13-where-v1-is-exposed-inventory) | Section 2.12: a fourth residual, forgery or withdrawal of handle entries by an attacker who derives the classical identity key, added at the end of the section, in the form of section 2.9; the introduction says four things instead of three. No other text changed |
| 2026-11-08 | [ADR 0021 §4](../adr/0021-mailbox-write-permission.md#4-consequences) | Section 2.9: "Handshake pool and established slots", "Stream count" and "QUIC Initial flood" name their closing cards by title and slice (this page holds no card ids); in "Handshake pool" the sentence that the page is updated when the row is accepted is removed (the row is accepted); no meaning changes |
| 2026-11-08 | [ADR 0021 §4](../adr/0021-mailbox-write-permission.md#4-consequences) | Section 2.9 and section 2.12: the "Closes it" text of every residual that had no full fix names its end by title, slice and gate: "Handshake pool and established slots", "IPv6 grouping", "Intro queue flood" and "QUIC Initial flood" (the M2.1 grouping and slot cards, the M2.3 QUIC cards, the distributed DoS run of M5), "Transport metadata" (the hybrid key exchange card of M2.3), "Active impersonation of a device session" (the crypto-agility review of each gate, Gate M5) and "Trust on first use of identity records" (the PQ verification string card, moved from M6 to M4). The signed texts are unchanged |
| 2026-11-08 | — | Sections 2.1, 2.6 and 2.11: the adapted sealed sender is placed in milestone M4, before the v1 release gate (decision of 2026-11-08), not in Phase 2; the grant-only link of section 2.6 and the closing paragraph of section 2.1 name its closer by title, slice and gate; the relay hop for mailbox reads is named for the reader's IP address. No value changes |
| 2026-11-08 | — | Section 2.1: "Who sends to whom" is hidden from every storing node (the sealed sender does not hide it from a global observer). Section 2.12, "Transport metadata": the hybrid group is stated for QUIC, and for TCP only when TCP moves from Noise to TLS; if TCP keeps Noise, that half stays classical until its own closer is named. Section 2.9, "QUIC Initial flood": QUIC stays off by default until the distributed DoS run of M5, as [ADR 0003 §6.1](../adr/0003-private-network-transport.md#61-quic-stays-off-by-default-until-the-m5-distributed-dos-run) now states. No value changes |
| 2026-11-11 | [ADR 0002 §2.10, R7](../adr/0002-password-kdf.md#210-memory-hygiene-summary-and-accepted-risks) | Sections 2.2 and 2.4: a rolled-back profile still reuses message keys, but every plain ratchet message now has fresh bytes in its first cipher block (padding version 2, [ADR 0011](../adr/0011-identity-signing-domains.md#plain-ratchet-padding-padding-version-2); [ADR 0013](../adr/0013-randomness.md) row 31), and a session-starting one already had them (its signed binding), so an observer of the mailbox sees no more than a repeated ratchet header (a counter sent twice), not which leading blocks two payloads share; the refused repeated counters and the re-opened read blobs stay. |
| 2026-11-11 | [ADR 0012 §2.8](../adr/0012-crypto-agility-and-pq-roadmap.md#28-signatures-stage-q2) | Section 2.12: a fifth residual, "False identity conflict" (a quantum forger of `XEdDSA` makes the contacts that pinned an account mark it changed; availability only; accepted with decision U1 of 2026-11-07; closed by the crypto-agility review of each gate, Gate M5, once a post-quantum identity root exists; bounded by the PQ verification string of M4), added at the end of the section, in the form of section 2.9; the introduction says five things instead of four. Section 3: the proof of an identity conflict listed as a custom construction. No other text changed |
| 2026-11-12 | [ADR 0001 §2.7.2](../adr/0001-seed-and-identity-derivation.md#272-invariants-on-secrets-items-1-to-5) | Sections 2.2 and 2.4: section 2.4 states that `mlock` and `MADV_DONTDUMP` are not built yet and that secret buffers are plain zeroizing boxes; section 2.2 adds one residual, "Secret pages can reach swap or a hibernation image" (MEDIUM, closed by the locked-memory port card of M2, Gate M2). No other text changed |
| 2026-11-13 | [ADR 0006 §2.3](../adr/0006-openmls-for-communities.md#23-storage) | Section 2.8: the advisory RUSTSEC-2026-0459 (`SQLite` uninitialised memory through a planted `-wal` file) and RUSTSEC-2026-0486 (`rustix`), their severity per path and their closing by the upgrade to `rusqlite` 0.42.0 (`SQLite` 3.54.1 on both build shapes, `rustix` 1.1.6, two pinning tests). No other text changed |
| 2026-11-13 | — | Sections 2.5 and 2.6: the citations of ADR 0023 point to the rules of the governance design (not published yet), which now holds the values ADR 0023 used to carry. No other text changed |
| 2026-11-14 | [ADR 0001 §2.5, "The sealed seed"](../adr/0001-seed-and-identity-derivation.md#25-only-a-validated-seed-carries-seed-bytes) | Section 2.13 added: the seed is stored sealed under the root key inside `SQLCipher`; what a root-key compromise exposes (the seed, hence the identity and every derived key, the rest of the database and `HK`); why this is accepted, from the pre-ADR design document and ADRs 0001, 0002, 0008 and 0013; no residual open. No value is new. No other text changed |
| 2026-11-14 | [ADR 0001 §2.1.2](../adr/0001-seed-and-identity-derivation.md#212-the-seed-canonical-form-and-typed-input) | Section 2.14 added: a mistyped or mis-copied seed and the check letters (what they catch, what they leak, why there is no oracle on the stored seed, and that phishing stays attack 5 of section 2.10). Section 2.10, attack 5: the seed is typed as 64 characters or as 80 with the check letters. |
| 2026-11-14 | [ADR 0002 §2.1.1](../adr/0002-password-kdf.md#211-local-key-protection-the-scheme-and-its-rules) | Section 2.2: the residual of an old key-file copy together with the old password names its closer, the card of M4 that rotates the root key and the database key after a suspected compromise (Gate M4, decision of 2026-10-23), and what stays open after it (a copy of the database made before the change); section 2.13 names the same closer. No value is new. No other text changed |
| 2026-11-14 | [ADR 0002 §2.10](../adr/0002-password-kdf.md#210-memory-hygiene-summary-and-accepted-risks) | Sections 2.2 and 2.4: the R7 text no longer says that no one can forge a message after a restore. It states what a restored contact list does: the send side is closed at a current node by the first send per device after each profile open, and the receive side is bounded (decision of 2026-11-14): a message names its sender only when a list a node served in this open confirmed the device, every other message is shown with no sender, so at a node that serves the revoking list no message of a removed device is shown as the contact's. What stays on both sides is the residual of a node that withholds the list (ADR 0014 §2.9, row 1). No value is new |
| 2026-11-15 | [ADR 0001 §2.9.1](../adr/0001-seed-and-identity-derivation.md#291-accountid-a1-and-canonical-identity-keys-a2) and [ADR 0012 §2.4](../adr/0012-crypto-agility-and-pq-roadmap.md#24-what-forces-a-new-account) | Section 2.12 rewritten for the `AccountId` v2: ML-DSA-87 replaces ML-DSA-65; "Trust on first use of identity records" becomes "First sight of an account" (the paths that carry the full `AccountId` are closed by construction, the full-handle path is bounded by 2^80 classical work and about 2^40 Grover calls, and PQ-18 is no longer named as the closer: the earlier text was wrong); the handle-entry residual carries `pq_key_hash` and the exact encoding maximum; the false-conflict residual states that the pinned classical key is broken and nothing is re-pinned; one residual added (MLS community credentials and device sessions stay classical, closer PQ-16 in M5; PQ-9 only gives a root to chain to). Section 2.11 (linking): the temporary identity has a `LinkingTemporaryId`, never an `AccountId`. Section 2.13: ML-DSA-87. Section 2.2: states that the `SQLCipher` database key is random and wrapped, never derived, with the link to [ADR 0002 §2.11](../adr/0002-password-kdf.md#211-the-database-key-is-random-and-wrapped-under-the-root-key-not-derived); no value is new |
| 2026-11-16 | [ADR 0021 §4](../adr/0021-mailbox-write-permission.md#4-consequences) | Section 2.1: a paragraph on the contact card. The card names one to four node addresses, the client dials them, and the codec checks form, not destination. No other text changed |
| 2026-11-21 | [ADR 0021 §2.6.1](../adr/0021-mailbox-write-permission.md#261-revocation-of-the-permission-blocking-own-device-revoke-the-rotation-values-and-rules) and [ADR 0012 §1.3](../adr/0012-crypto-agility-and-pq-roadmap.md#13-where-v1-is-exposed-inventory) | Section 2.6: the own-device rotation is stated as built, with its bound (a deadline of 1 h to 48 h per mailbox, at the open or while open), the command-line open (`receive --network`, per network), the sibling grant with no recovery after a completed round, the fallback of ADR 0021 Q13 not built (milestone PV) and its v1 effect, the re-check draw as wired, and the exclusion of the revoked device marked as holding against a classical attacker. Section 2.12: a seventh residual, "Mailbox and intro-queue proofs" (`MK`, `WK` and the intro read and confirm by the device authentication key), with its harms in numbers and PQ-16 (Gate M5) as its closer, accepted; "Transport metadata" points at it; "False identity conflict" states that the mark and the Verified bit are per device, its bound, and the M4 linking-screen design that shows the not-carried count. Section 2.1: the write-key sentence holds against a classical attacker. A second copy of section 2.14 inside this change log is removed. No other text changed |
| 2026-11-22 | [ADR 0008 §2.7](../adr/0008-keystore-second-factor.md#27-the-factor-port) and [ADR 0008 §3](../adr/0008-keystore-second-factor.md#3-consequences) | Section 2.3, "T1 on Linux, another Secret Service provider": the sentence that a swap inside one operation cannot mix the two stores now holds for a new provider only; the paragraph states the mark read at both ends of a read, a removal and a creation, and the three low rows it leaves open (a copy of the same store, a switch and a switch back, a reused object path) with their bounds and the end of the first. The signed text of R4 is unchanged |
| 2026-11-22 | [ADR 0008 §2.7](../adr/0008-keystore-second-factor.md#27-the-factor-port) and [ADR 0008 §3](../adr/0008-keystore-second-factor.md#3-consequences) | Section 2.3, "T1 on Linux, another Secret Service provider": a copy of the same store that lacks a later item no longer reports a lost key or retires its record: a proven absence counts only beside the witness of the name, written after the item; R-A closed, R-B and R-C re-checked (R-C bound restated per replacement), new low row R-D; the signed text of R4 is unchanged |
| 2026-11-22 | [ADR 0008 §2.10](../adr/0008-keystore-second-factor.md#210-the-locator-file) and [ADR 0008 §3](../adr/0008-keystore-second-factor.md#3-consequences) | Section 2.3, "T1 on Linux, another Secret Service provider": one sentence after the signed text of R4 scopes it: a confirmed remove-anyway may forget an attempt record (`0x01`) of another boot whose store cannot be reached, whose item never protected a durable wrap, and never a superseded record (`0x02`), which keeps the R4 promise. The signed text of R4 is unchanged |
| 2026-11-22 | — | Section 2.2, new paragraph "Platforms": only Linux creates or opens a profile and every other native target refuses before it touches a file, as built (the predicate, its three choke points, the off-unix answers) with its test names, and the bound that the tests run on Linux and that no claim is made for Windows or macOS before Gate MPLAT. No other text changed |
| 2026-11-23 | [ADR 0021 §2.0](../adr/0021-mailbox-write-permission.md#20-the-node-and-its-mailboxes-the-head-rules) | Section 2.9: the stated residuals of the node limits ("Residual, kept request buckets", "Residual, `Register` prefix table at its cap" with its open-admission sub-bullet, "Residual, half-open and established connections" with its restatement of 2026-11-22, and "Residual, QUIC listener turned on by its owner") are added at the end of the section, in the words in which they were signed or stated in the design document, whose rules are now in ADR 0021 §2.0; card ids are replaced by title, slice and gate. The three earlier verbatim quotes and the paraphrased restatement point to them, so each signed text stands once; "IPv6 grouping" names the run that measures the kept-bucket store. Cites of the design document point to ADR 0021 §2.0 and §2.7.1. No signed text and no number changed |
| 2026-11-23 | [ADR 0002 §2.12](../adr/0002-password-kdf.md#212-record-tags-and-the-record-set-sum) | Section 2.2, the bullet on an attacker without the database key: the per-page rollback and the overflow splice that the page HMAC lets through, their refusal by the record tags, the record-set sum and the name order of the open scan, the page structure check (`PRAGMA quick_check`: freelist and page-1 header), the bound at rest with its exception for an older overflow page (refused at the read, the record then unreadable, recovery by the seed), the window inside one session and the cost to the user. Section 3: the record tags and the record-set sum listed as a custom construction. No other text changed |
| 2026-11-25 | the pre-ADR design document (its rules now live in the ADRs) | Section 1: the exception to end-to-end encryption (public communities, not built). Section 2.1: the claim table of the design document in full (all nineteen rows, the table of the sender's records and the closing paragraph; the rows of surfaces that are not built are named), and the deniability of contact added to "Not protected in v1". Section 2.2: "A restored profile". Section 2.6: "History after a revoke". Section 2.9: "A publish dropped at the job bound". Section 2.15 added: the security tests of the design document, the ones of unbuilt surfaces marked. Section 3: the list of custom constructions of the design document and, in section 3.1, its risks, those of unbuilt surfaces marked. No claim of the spec changed |
| 2026-11-29 | [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html) | Section 2.8: the advisory RUSTSEC-2026-0620 (incorrect AVX-512 scalar multiplication in `curve25519-dalek`), its severity per version (5.0.0 closed by 5.1.0, 4.1.3 through `snow` LOW and ignored by ID in `deny.toml` and `fuzz/deny.toml`) and its closing condition. No other text changed |
| 2026-12-01 | [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html) | Section 2.8: the advisory RUSTSEC-2026-0620 is closed (`snow` 0.10.2 on `curve25519-dalek` 5.1.0, both ignores removed). No other text changed |
| 2026-12-03 | [ADR 0025 §2.4](../adr/0025-device-linking-bundle.md#24-fingerprint-invitation-code-and-check-code-section-93), [ADR 0021 §2.0](../adr/0021-mailbox-write-permission.md#20-the-node-and-its-mailboxes-the-head-rules) and [ADR 0012 §4](../adr/0012-crypto-agility-and-pq-roadmap.md#4-open-work) | This row was added on 2026-12-04; the landing of 2026-12-03 had no row of its own. Sections 2.10 and 2.11: the check code is computed from the fetched bundle, not from the key, so two groups cost 2^40 signed bundles. Section 2.9: the half-open restatement gains its traffic numbers, its availability-only effect and its closers, and the first read-budget row gains two pins. Section 2.12: new closers before Gate M2 (the CB1 second-signature work, the intro-queue second-signature work, the QUIC post-quantum key-exchange work), and the closers of "Mailbox and intro-queue proofs" are accepted 2026-12-03. Section 3: the list of custom constructions names each one ADR by ADR. The rest of that landing is wording for outside readers |
| 2026-12-04 | Gate M1 security review: the final security review of milestone M1 on Linux (not published) | That review found no open critical, high or medium finding, and every residual of this page stays as stated. Section 2.12: the eighth residual, "Linking temporary identity" (the introduction says eight things, and the section lists eight). Section 2.15: the test list names the resurrection of a revoked device across a tombstone compaction. Section 2.9: the rows that said they were still to be accepted name their acceptance date |
| 2026-12-04 | [ADR 0025 §10, "After a link"](../adr/0025-device-linking-bundle.md#10-devices-the-user-steps), [ADR 0025 §11](../adr/0025-device-linking-bundle.md#11-decision-rows), [ADR 0027 §2.4](../adr/0027-own-device-list-change-notice.md#24-the-notices), [§2.5](../adr/0027-own-device-list-change-notice.md#25-where-the-code-lives-and-the-event-every-front-end-gets) and [§4](../adr/0027-own-device-list-change-notice.md#4-residual-risks) | Section 2.10 now states the linking decisions of 2026-10-24 as built, no longer as proposals: M-seed-warning (`SEED_WARNING` on the linking screens: the seed is the whole account, never give it to anyone, only a new account takes it back) and M-notice (the other devices raise a notice that stays until answered, ADR 0027). Attack 4 no longer says that no other device is notified; it states what stays open: detection, not prevention (ADR 0027 R1), and lag and withholding (ADR 0027 R2). Attacks 1 and 2: the check code optional on the QR path and no typed or picked code are recorded as decisions, with their residuals kept as the accepted cost. Attack 5: the seed warning is listed under "Mitigation today". The summary keeps only what is still undecided. No value or decision of an ADR changed |
| 2026-12-04 | [ADR 0012 §10.6](../adr/0012-crypto-agility-and-pq-roadmap.md#106-dual-signatures-stage-q2) | Section 2.12, "Forgery or withdrawal of handle entries": the handle entry is dual-signed by design (`XEdDSA` and ML-DSA-87, both required, the ML-DSA-87 key carried in the entry), and the row names its closer, the username implementation, before Gate M2. Section 2.12, "Mailbox and intro-queue proofs": the comparison with the handle lock-out is dropped. Section 3.1: the usernames risk says the same. Section 2.12, introduction: the `HandleEntry` is listed with the dual-signed records, and of the eight items, seven are open and the handle one is closed by design, not built. Section 1, row "Attacker trying to squat or impersonate": entry forgery holds against an attacker with a quantum computer too, and filling a node's share for handle entries with many accounts is stated as a residual with its numbers and its closer. No other text changed |
| 2026-12-04 | [ADR 0030](../adr/0030-usernames.md) | Section 1, the squat row: the share residual is closed (the share of a network of `--max-total-bytes`, `ShareFull` before any signature, each account counted against the identity limit), and the slots and the dual signature are built. Section 1, "Not built": the rows about handles describe built surfaces. Section 2.12, "Forgery or withdrawal of handle entries": the record exists, and a record is signed with a time never lower than the last record a node held, and a record that every node refused does not raise it. Section 1, the squat row: a node holds at most one share per served network, bounded also by `--max-identities` times `--max-handle-records-per-account`, with no promise of a later quota. Section 2.12 introduction and section 3.1: the `HandleEntry` and the correlation bullet say built; private networks and the client screen stay not built. Section 3.1: the usernames risk names what is built and what is not. |
| 2026-12-05 | [ADR 0030](../adr/0030-usernames.md) | Section 2.12, "Forgery or withdrawal of handle entries": the device follows a held `published_at` and a name time only up to its clock plus the skew, and a node does not let a held time later than its clock plus its skew refuse a lower one, so one node that took a far-future record cannot lock the account. New paragraph "Pre-dated replay of a handle entry": severity LOW, the current bound, closer the signed-record-times work of milestone M2.6b |
| 2026-12-05 | [ADR 0008 §2.4](../adr/0008-keystore-second-factor.md#24-windows-and-linux-designs-each-is-validated-on-its-own), [ADR 0012 §8](../adr/0012-crypto-agility-and-pq-roadmap.md#8-residuals-and-abuse-cases), [ADR 0023](../adr/0023-node-reclaim-and-administrator-replacement.md) and [ADR 0028 §2.1](../adr/0028-where-rules-and-ports-live.md#21-the-store-port-the-trait-is-the-record-key-value-the-tags-are-above-it) | Sections 1, 2.2, 2.3, 2.6 and 2.13: the hardware factor of tier T0 and the no-password mode are marked not built. Sections 2.1, 2.6 and 2.11: the adapted sealed sender is designed in milestone M2.4 and built in milestone M2.8, before Gate M2 (the web client in M4), and the two linking rows of the claim table put what the node cannot learn in that column. Section 2.2: the web store rationale follows the record backend trait of ADR 0028 §2.1, the bound at rest is summarised with a link to ADR 0002 §2.12, and the ADR 0029 sentence of "A restored profile" is removed. Section 2.6: the history paragraphs state one decided, not built node binding; the reclaim and replacement paragraphs are a short summary of ADR 0023 with its residuals, and the first-start code and the reclaim code follow one rule. Section 2.9: the numbers of the kept request buckets stand once, and the half-open lead-in names the current 128 established slots. Section 2.10: linking by QR code is marked not built. Section 2.11: the private-network rows say which parts are not built. Section 2.12: nine items, eight open; the closers of the session binding and of the intro proofs name a per-device ML-DSA-87 key, the mailbox registration and confirm a hybrid mailbox key, and the linking temporary identity its ML-DSA-87 half, all before Gate M2; the identity conflict proof is built and runs on contact accept; the MLS certificate is milestone M6. Section 2.15: the write key replaced after a block is its own not-built item. Section 3.1: the leaked-write-key residual has no rotation action yet, and the intro numbers link section 2.9. Every residual names its acceptance date instead of a signer. No value of an ADR changed |
| 2026-12-05 | [ADR 0030 §3](../adr/0030-usernames.md#3-the-client), [ADR 0019 §5](../adr/0019-encrypted-history-format.md#5-review-checklist-of-the-custom-construction), [ADR 0012 §8](../adr/0012-crypto-agility-and-pq-roadmap.md#8-residuals-and-abuse-cases), [ADR 0003 §3.6](../adr/0003-private-network-transport.md#36-per-network-policy-switch-and-its-default) and [ADR 0004 §13.5](../adr/0004-crate-graph.md#135-decision-rows-about-the-crate-graph) | Section 2.12, "Forgery or withdrawal of handle entries": a device that keeps using a name renews its entry once the oldest held entry is 60 days old (30 to 80, ADR 0030 section 3), and a held renewal refuses an older replayed record. Section 2.12, "First sight of an account": `find_username` and `search_usernames` are marked built. Section 3: ADR 0019 is Accepted on 2026-12-05, and its link points to section 5 under its new heading. Section 2.12, "Mailbox and intro-queue proofs", "Closes it": the dual `WK` proof on every `Put` and the mailbox registration, read and confirm under the hybrid mailbox key (milestone M2.5a, ADR 0012 section 8, R17). Section 3.1, data plane: the public TCP surface is to be measured with 2 to 4 connections per peer in milestone M2.3b, and a decision row of ADR 0003 or ADR 0009 settles a miss of the 2x criterion before Gate M2 (it no longer says "closed in M2.3"). Section 2.2, "Platforms": no build for Windows or macOS opens a profile before its lift, Windows in milestone MPLAT and macOS in milestone MMAC; MMAC joins the short milestone names of the introduction. Sections 2.2 and 2.13: the root-key and database-key rotation is milestone M2.10, before Gate M2. Section 2.9, "QUIC Initial flood", "Closes it": the three conditions of ADR 0003 section 3.6 (the vendored QUIC patch, E1 on Initials, and the close of the Retry connect failures; Retry is never on while that is open, and E1 alone is not enough), and the stated-residuals lead-in names the Initial rate rule as the work of the "Retry hardening card". Section 2.9: the log hygiene link points to `docs/security/logging.md`. Section 2.10: the notice screen of the client is named by its work and milestone. Section 2.12, "First sight of an account": PQ-18 is built in milestone M1.5 (`Profile::contact_safety_number`) and stays not the closer of the first-sight gap. Section 1, "Not protected in v1": the relay hop for mailbox reads is the client work of milestone M2.8, before Gate M2. No other text changed |
| 2026-12-05 | [Security rules of the desktop client](desktop-client.md) | Sections 2.3, 2.4 and 2.13: one paragraph or sentence each places the residuals of the desktop client, which is not built yet (secrets in clear in the client process and in the webview helper processes; rendered and typed secrets and message text in buffers that are not wiped, a residue wider than R3 of ADR 0002 and not accepted in an ADR yet; the seed in the UI layer while it is shown or typed), with a link to the page that states them. No other text changed |
| 2026-12-06 | [ADR 0021 §2.6.2](../adr/0021-mailbox-write-permission.md#262-durable-outbox-sender-side) | Section 2.1: row "Contact who sends a text, and the node of that contact's mailbox" added: what the delivery acknowledgement tells the sender and a watching node, the jittered first try or the next send to that device that takes it along, and why a message request gets no acknowledgement before it is accepted. |
| 2026-12-06 | [ADR 0021 §2.6.2](../adr/0021-mailbox-write-permission.md#262-durable-outbox-sender-side) | Section 2.1, row "Malicious node": a loss is not only detected: the sender seals the text again once after the wait of 72 hours (a new seal under the same message id, from the history row), and a copy nothing answers ends as failed, with the reason the grants of the sender give. Names the real-node test that proves it. |
| 2026-12-07 | [Security rules of the desktop client](desktop-client.md), [ADR 0004 §6 item 5 and §7](../adr/0004-crate-graph.md#6-cryptographic-toolkits-below-other-crates) | Sections 2.3, 2.4 and 2.13: the desktop client is built (create account, app shell, contacts of this session, 1:1 chat, user colours) and runs on macOS only after the lift of the native target gate; the residuals these sections place are unchanged and were not measured on the build. Section 3.1, the usernames item: the client's names step, search by name, trust chip and safety number are built; the display rules for a shared name are not. No other text changed |
| 2026-12-07 | [ADR 0021 §2.6.2](../adr/0021-mailbox-write-permission.md#262-durable-outbox-sender-side) | Section 2.1: residual R added, a second display of a text after its id left the receiver's set of seen message ids (at most one extra display for each extra ciphertext); the row "Contact who sends a text" is unchanged: an acknowledgement that cannot be queued is owed and settles later, never dropped |
| 2026-12-07 | [ADR 0021 §2.6.2](../adr/0021-mailbox-write-permission.md#262-durable-outbox-sender-side) | Section 2.1: residual R replaced by two closed rows (a copy released after its id left the seen set is refused by the eviction watermark and the floor, never acknowledged; a future or past sender time is bounded to the clock plus one hour), with the residual of the profile rollback (ADR 0002 R7), and a row for what the recipient learns of the sender's clock and of how long a copy waited; the row on a future or past sender time also states the bound of a flood from more than 65 536 sender accounts (the floor rises to at most the clock plus one hour, nothing is shown twice) |
| 2026-12-07 | [ADR 0021 §2.6.2](../adr/0021-mailbox-write-permission.md#262-durable-outbox-sender-side) | Section 2.1, row "Contact who sends a text, and the node of that contact's mailbox": the acknowledgement at the acceptance of a message request is built (stored owed, sent once when the sender is accepted and its grant arrived); what it reveals (which request copies each device opened, not when) and the acceptance on another device that settles nothing on this one until milestone M2.10. |
| 2026-12-07 | [ADR 0021 §2.6.2](../adr/0021-mailbox-write-permission.md#262-durable-outbox-sender-side) | Section 2.1, row "Malicious node": a node that refuses or is down at the send no longer loses the text of a stored contact: it is kept as a pending row, with no text outside the history row, and sealed once a node serves the keys, never for a device revoked or added since the send nor while the identity is marked changed; else it ends as failed at the age limit of 7 days. Names the real-node test that proves it. |
| 2026-12-07 | [ADR 0028 §2.10](../adr/0028-where-rules-and-ports-live.md#210-the-local-chat-history) | Section 2.1: row "A history that fills the disk and the unlock time" added: the local history is bounded in charged bytes (profile and conversation), the unlock time at a full history is measured against 300 ms, and what a full history does to a send and to a received text. |
| 2026-12-08 | [ADR 0028 §2.10](../adr/0028-where-rules-and-ports-live.md#210-the-local-chat-history) | Section 2.2: paragraph "The optional retention of the local history" added: the rule is off by default, keeps the newest 100 to 100 000 rows of each conversation, deletes in chunks of at most 100 rows, leaves an account with a queued or pending copy untouched, keeps the row of an unacknowledged copy and every newer row, and never removes a seen message id or a watermark; what it limits for a thief who knows the password, and the tests that prove it. |
| 2026-12-08 | [ADR 0028 §2.10](../adr/0028-where-rules-and-ports-live.md#210-the-local-chat-history) and [ADR 0021 §2.6.2](../adr/0021-mailbox-write-permission.md#262-durable-outbox-sender-side) | Section 2.1: row "A contact or stranger who fills the profile to slow the unlock" added: the open of a profile with every capped family full is measured against 1 000 ms, the queued-bytes maximum of the outbox is lowered from 512 to 64 MiB, and two residuals are named with their closing work (families with no cap; the cost of a send and a history page after the open). |
| 2026-12-08 | [ADR 0021 §2.6.2](../adr/0021-mailbox-write-permission.md#262-durable-outbox-sender-side) and [ADR 0028 §2.10](../adr/0028-where-rules-and-ports-live.md#210-the-local-chat-history) | Section 2.1, row "A contact or stranger who fills the profile to slow the unlock": the residual of the cost of a send and of a history page after the open is closed: the caps and the delivery states are read from the names and stored value lengths of the outbox ranges, with one batched read for a page, so their cost does not grow with the queued bytes, and the open plus the 50 delivery states plus a send is bounded by 1 000 ms. The residual of the families with no cap stays open. |
| 2026-12-08 | [ADR 0021 §2.6.2](../adr/0021-mailbox-write-permission.md#262-durable-outbox-sender-side) and [ADR 0028 §2.10](../adr/0028-where-rules-and-ports-live.md#210-the-local-chat-history) | Section 2.1, row "A contact or stranger who fills the profile to slow the unlock": the maximum of the awaiting total of the outbox is lowered from 65 536 to 32 768 (and that of the awaiting cap per account from 32 768 to 16 384), because the open plus the calls of a full profile at the range maximum took 1 061 ms against the threshold of 1 000 ms. |
| 2026-12-08 | [ADR 0014 §2.6.2](../adr/0014-identity-record-transport.md#262-module-notes-the-prekey-and-seen-base-key-records-of-cratesstore) and [ADR 0028 §2.10](../adr/0028-where-rules-and-ports-live.md#210-the-local-chat-history) | Section 2.1, row "A contact or stranger who fills the profile to slow the unlock": the residual of the seen base keys of accepted contacts is closed: every seen base key is listed under its sender account in one list per account, at most 64 live entries for a message request and 254 (two fresh states for each of the 127 device ids) for an accepted contact or the own account, and a fresh state of an account at its cap is refused for good with nothing stored and nothing evicted. The account's new sessions past the cap wait until the wipe of the prekey pair frees entries (at most about 90 days); held sessions and other accounts are unaffected and replay protection is unchanged. The cost of one account at the cap is about 0.9 ms of open, an estimate until the whole-open measurement includes it. |
| 2026-12-09 | [ADR 0028 §2.10](../adr/0028-where-rules-and-ports-live.md#210-the-local-chat-history), [ADR 0014 §2.6.2](../adr/0014-identity-record-transport.md#262-module-notes-the-prekey-and-seen-base-key-records-of-cratesstore) and [ADR 0021 §2.6.2](../adr/0021-mailbox-write-permission.md#262-durable-outbox-sender-side) | Section 2.1, row "A contact or stranger who fills the profile to slow the unlock": the message requests are in the whole-open measurement: at most 64, one worst request stores 510 556 bytes and adds 2.0 ms of open, and one accepted account at 254 seen base keys adds 0.333 ms (the estimate of 0.9 ms is replaced). A flood of 64 new strangers flushes every unread request, and a request survives at least 63 new strangers; the intro limiter makes that flood need at least 13 source prefixes. The maxima of the outbox are lowered so that the open of a full profile at the range maximum stays within 1 000 ms with the requests added: awaiting total 16 384, finished records 4 096, queued total 8 192, queued per account 4 096. |
| 2026-12-10 | [ADR 0018 §11](../adr/0018-client-peer-id.md#11-the-decided-row-of-the-spec-no-proof-of-work-for-client-peerids) | Section 3.1, the Sybil bullet: the proof of work is stated for the node `PeerId` only; a client `PeerId` carries none. No other text changed |
| 2026-12-10 | [ADR 0002 §2.10](../adr/0002-password-kdf.md#210-memory-hygiene-summary-and-accepted-risks) | Section 2.2: a new paragraph names the rollback journal as the copy that `secure_delete` does not cover, for every page a transaction changes (deleted rows and seen ids, superseded session states, deleted one-time prekey private keys and write keys), with residual R10 of ADR 0002 §2.10 and its closer in milestone M2.10; the retention paragraph points to it. No other text changed |
| 2026-12-10 | [ADR 0019 §2.10](../adr/0019-encrypted-history-format.md#210-who-can-decrypt-and-what-a-swarm-node-sees) and [ADR 0025 §10](../adr/0025-device-linking-bundle.md#10-devices-the-user-steps) | Section 2.1: the row "Swarm node storing encrypted history" added (not built yet). Section 2.6: the paragraph "History after a revoke" holds the rule decided on 2026-11-03 (a node serves, stores and deletes history only for a device that is active in the `DeviceList` it holds; a notice; a delete the user confirms; no history epoch keys and no automatic wipe), its two limits and what a dishonest revoked device keeps; the paragraph "History writes are not yet bound to the `DeviceList`" is removed; the residual "Reading history with the seed after a revoke" added. |
| 2026-12-10 | [ADR 0022 §2.1 to §2.9](../adr/0022-account-seal.md#21-the-record) and [ADR 0022 §4](../adr/0022-account-seal.md#4-consequences) | Section 2.6: the part "What a seal does and does not do" added: what a seal ends, what it does not (no successor, not retroactive, no reach to a verifier that never receives it, no protection of old history, a seed holder can seal first), the detection on the owner's devices, and the residuals R1, R3 and the governance timing of R13, R17 and R19 of ADR 0022, the last standing only with ADR 0024 (Proposed); the rules pending ADR 0023 Q3(a) to Q3(c) are provisional. The storage cost follows the corrected "Better" bullet of ADR 0022 §4: no more than the per-account cap. The sentence "Nothing in the design stops this" now says that a seal ends the account where it reaches. No other text changed |
| 2026-12-10 | [ADR 0022, Status](../adr/0022-account-seal.md) and [ADR 0012 §10.2](../adr/0012-crypto-agility-and-pq-roadmap.md#102-registry-of-versioned-constructions) | Section 3: the account seal bullet, changed in place, names the record, the absorbing rule, the propagation and the governance side entry, links ADR 0022 and states its status: Accepted for sections 2.1 to 2.7 and 2.9; section 2.8 and the witness-dependent rules stand only with ADR 0024 (Proposed); not built. Row V14 of ADR 0012 §10.2 names the seal record and its governance side entry, and states that no later floor or format ratchet refuses a `v1` seal. No other text changed |
| 2026-12-10 | [ADR 0021 §2.7.1](../adr/0021-mailbox-write-permission.md#271-a-strangers-first-message-the-intro-queue-values-and-rules) | Section 2.1, row "Malicious node": a custodian flushes the message requests of an account at no cost; the bound (the 64 unread requests of the profile, through any custodian of the device) and its closer, eviction by custodian share, in milestone M2.7. No other text changed |
| 2026-12-10 | [ADR 0033 §2.3 and §5](../adr/0033-swarm-placement-capacity-and-loss.md#5-security) | Section 2.1: the rows "Reader of a node's capacity declaration" and "Member of a private network that holds or freezes every rendezvous slot" added (not built yet). Section 3: the capacity declaration, the random-block challenge and the weighted placement added (ADR 0033, Accepted). Section 3.1: the correlated-failure bound `C(n,k) / C(N,k)` added. No other text changed |
| 2026-12-10 | [ADR 0018 §7](../adr/0018-client-peer-id.md#7-where-the-rules-are-repeated), [ADR 0034](../adr/0034-node-peerid-proof-of-work.md), [ADR 0031](../adr/0031-node-key-at-rest.md) and [ADR 0032](../adr/0032-device-auth-pq-signature.md) | Section 2.1: the row "Node that serves a client connection" added (the `PeerId` of a client exists for one connection). Section 2.8: the paragraph "Node secrets at rest" states what the operator-key seal guards (only copies of the data directory taken without the operator key file) and what it does not. Section 3: two entries, the node `PeerId` proof of work and the operator-key seal of node secrets, with the places of their checklists and residuals. Section 2.12: the items "Active impersonation of a device session" and "Mailbox and intro-queue proofs" name [ADR 0032](../adr/0032-device-auth-pq-signature.md) as the decided closer (not built). Section 3.1: the Sybil bullet points to the cost per identity of ADR 0034. No other text changed |
| 2026-12-10 | [ADR 0035 §2.7](../adr/0035-history-synchronisation.md#27-rules-e-f-and-h-the-node-side) and [ADR 0035 §4.2](../adr/0035-history-synchronisation.md#42-residuals) | Section 2.1: the row "Swarm node storing encrypted history" says what the access rule shows (the account and device of every request, the link between an account's objects, the time and kind of every request). Section 2.6: in "History after a revoke" a new device publishes its list first and a node takes the key from the holders of the `DeviceList` key; the two open cases are decided (the list source with the fetch from `m` holders, the revocation push, failing closed), with the bounds R7, R8 and R9 of ADR 0035, and the bound of the residual "Reading history with the seed after a revoke" states them in place of the two open cases; "What a seal does and does not do" gains the purge of the account's swarm history at every node the seal reaches. No other text changed |
| 2026-12-10 | [ADR 0019 §2.11](../adr/0019-encrypted-history-format.md#211-padding-a-rule-of-the-format-and-its-scheme), [ADR 0019 §2.10](../adr/0019-encrypted-history-format.md#210-who-can-decrypt-and-what-a-swarm-node-sees) and [ADR 0035 §4.3](../adr/0035-history-synchronisation.md#43-checklist-of-the-node-side-rules-e-f-and-h) | Section 3: the entry of the encrypted history format states that its amendments of 2026-12-10 (the padding scheme and the access rule) are Accepted after an independent review of its section 5 checklist on the final text; the entry of the history synchronisation also names its node side (the history request and its proof, the identity-signed delete, the `DeviceList` fetch rule, the replica rule for stored proofs, the seal paths) and reads Accepted after an independent review of its checklists on the final text. Section 2.1: the row "Swarm node storing encrypted history" and section 2.6: "History after a revoke" name ADR 0035 as Accepted. No other text changed |
| 2026-12-10 | [ADR 0012 §1.3](../adr/0012-crypto-agility-and-pq-roadmap.md#13-where-v1-is-exposed-inventory), [ADR 0012 §8, R18](../adr/0012-crypto-agility-and-pq-roadmap.md#8-residuals-and-abuse-cases), [ADR 0022 §4](../adr/0022-account-seal.md#residual-risks) and [ADR 0032](../adr/0032-device-auth-pq-signature.md) | Section 2.12: the tenth item, "Node keys stay classical" (the node key behind the `PeerId`, the capacity declaration, the rendezvous envelope and the witness votes; its bound from ADR 0033 T12 and R8, ADR 0010 §2.3.9 and assumption A-W of ADR 0024; closer the per-network ML-DSA-87 node key and the dual node signature, milestone M3); the introduction says ten items, nine open. Section 2.6: the seal residuals R2, R4, R8 and R14 of ADR 0022 in the form of section 2.9, and R5 with R1, each with its closer or the reason it is inherent. Section 3: the hybrid device proof of ADR 0032. Section 3.1: the points to verify of ADR 0019 with ADR 0035, ADR 0022 and ADR 0032. No value of an ADR changed |
| 2026-12-10 | [ADR 0001 §2.7.1, rule 11](../adr/0001-seed-and-identity-derivation.md#271-rules-on-secret-types-and-libsignal-types) and [ADR 0001 §2.7.2, invariant 4](../adr/0001-seed-and-identity-derivation.md#272-invariants-on-secrets-items-1-to-5) | Section 2.2, "Secret pages can reach swap or a hibernation image": narrowed, not closed. Every fixed-length secret block is `mlock`ed and, on Linux, marked `MADV_DONTDUMP`; the bound names what stays outside (variable-length buffers, hibernation images, a host whose hard limit refuses the lock and its one report line, Windows and macOS refused at start), the stack copies (library copies inherent, own temporaries such as the signing randomness, which needs no lock) and the closing work (milestones M2.0d, M5 and MPLAT). Section 2.4: the as-built sentence states the locked blocks. Section 2.13: the swap entry says narrowed. Severity unchanged (MEDIUM) |
| 2026-12-11 | [ADR 0025 §2.8.6](../adr/0025-device-linking-bundle.md#286-the-grants-that-did-not-fit-the-overflow-batches) and [ADR 0001 §2.7.1, rule 11](../adr/0001-seed-and-identity-derivation.md#271-rules-on-secret-types-and-libsignal-types) | Section 2.2, "Secret pages can reach swap or a hibernation image": the line "Closes it" no longer lists "device linking opens one received grant at a time" as future work, because it is built (the bound already states it). The closers that remain are milestones M5 and MPLAT. No other text changed |
| 2026-12-11 | [ADR 0036](../adr/0036-mailbox-new-message-notice.md) | Section 2.1: a row for the node that holds a notify stream (what it learns beyond a poll, what an observer sees, what a prober cannot learn). Section 2.9: "Notify streams", with the caps, the added stream per connection, the default of 118 established connections that keeps the transport term from growing (computed), the client bound with `Vc` = 5 (computed), the availability effect of held slots (closer the distributed denial-of-service run work before Gate M5) and the timing exposure as inside the global-observer exclusion. Section 2.12, "Mailbox and intro-queue proofs": the two notify subscribes listed with the proofs they copy. ADR 0036 is Proposed and nothing is built. No other text changed |
| 2026-12-11 | [ADR 0004 §13.5](../adr/0004-crate-graph.md#135-decision-rows-about-the-crate-graph) and [ADR 0001 §3](../adr/0001-seed-and-identity-derivation.md#3-consequences), open point "What the locked memory of 2.7.1 rule 11 does not cover yet" | Section 2.2, "Secret pages can reach swap or a hibernation image", "Closes it": the first run of the lock path on macOS closes in milestone MMAC (Windows locked pages stay in MPLAT); section 2.13 names MMAC beside MPLAT for the same work. No other text changed |
| 2026-12-11 | [ADR 0021 §2.16](../adr/0021-mailbox-write-permission.md#216-where-a-put-goes-only-the-node-the-grant-names) | Section 2.1, after the card paragraph: a `Put` goes only to the first node of a card the recipient issued; a contact held with no such card is sent to through a target the sdk makes (`target_of_contact`), which names no mailbox node, and the fan-out, the rotation and the intro answer use the intro queue; the residuals (intro limits shared with the W10 answers, a card the sdk cannot vouch for, an acknowledgement that a made target never sends and a queued `Put` copy ahead of it) and the closer (the work where the sealed write grant names the grantor's mailbox node, milestone M2.5a, before Gate M2). Section 2.6: the grant-only messages of a rotation are intro writes, and the sealed sender removes the clear header of intro blobs too. Section 2.15: the attack item of a `Put` at a node no card of the contact names (a resend leaves a queued `Put` copy queued). No other text changed |
| 2026-12-11 | [ADR 0021 §2.16.1](../adr/0021-mailbox-write-permission.md#2161-where-a-put-goes-values-and-rules) | Section 2.1, after the card paragraph (a grant names the node of this run, no `Put` to the own class U node, and the node-move residual with its bound and closer): the sealed write grant carries the node of the grantor's mailbox and a `Put` goes only to that node, so the three residuals of the card paragraph (intro limits for held contacts, a card the sdk cannot vouch for, an acknowledgement and a queued text copy that a made target never moved) and their closer are removed; the canonical check of the node and the refusals of a received grant are stated. The attack list: the `Put` to a node the grant does not name. No other text changed |
| 2026-12-12 | [ADR 0021 §2.0](../adr/0021-mailbox-write-permission.md#20-the-node-and-its-mailboxes-the-head-rules) | Section 2.9, "Handshake pool and established slots", "IPv6 grouping" and "Residual, half-open and established connections": the IPv6 `/48` and `/32` caps are built, an address that embeds an IPv4 address (6to4, Teredo, the NAT64 well-known prefix, IPv4-mapped) counts as that IPv4 address, the bound is recomputed (16 IPv4 addresses, or 16 /48s in at least 4 /32s, fill the handshake pool; 8 IPv4 addresses, or 8 /48s in at least 2 /32s, hold the established slots left for strangers) and the relay residual is stated |
| 2026-12-12 | [ADR 0031](../adr/0031-node-key-at-rest.md) | Section 2.8 and section 3: the node secrets at rest are built for the node secret and the identity seed (the `pnet` key is not). Section 2.12, "Node keys stay classical": the `PeerId` is kept across restarts. Section 3.1: a bullet with the points to verify of the built part (R2, R3, R4 and R7). No value of an ADR changed |
| 2026-12-13 | [ADR 0021 §2.7](../adr/0021-mailbox-write-permission.md#27-a-strangers-first-message-the-intro-queue), [ADR 0014 §2.6.2](../adr/0014-identity-record-transport.md#262-module-notes-the-prekey-and-seen-base-key-records-of-cratesstore) and [ADR 0011 §2.6.7](../adr/0011-identity-signing-domains.md#267-module-notes-the-stored-forms-and-rules-of-the-identity-records-sessions-and-first-messages-cratesstore-cratescore) | Section 2.1: a row for a stranger and a node against a profile whose user deletes message requests (what a delete tells, the replay rule and its limits, deletes not synchronised to linked devices) |
| 2026-12-17 | [ADR 0008 §2.3 rule 7 (b)](../adr/0008-keystore-second-factor.md#23-tiers-and-the-fallback-without-hardware) | Section 2.3: the quoted T1 sentence states that the macOS Keychain item (not built yet) is readable by any application of the user, with only the system's partition check, in place of the claim that the Keychain asks for items created by another signed app; a paragraph "T1 on macOS" states who can read the item. Section 2.2: a paragraph "T1 on macOS" states what a copy of the login keychain and the memory of `securityd` give a thief. Later the same day, with the macOS adapter built: the quoted sentence and the heads of both "T1 on macOS" paragraphs say "built and type-checked, not yet run on a Mac". No other text changed |
| 2026-12-17 | [ADR 0021 §2.14](../adr/0021-mailbox-write-permission.md#214-cost-per-write-on-the-node), [ADR 0036](../adr/0036-mailbox-new-message-notice.md) rule 5 and [ADR 0014 §2.5.2](../adr/0014-identity-record-transport.md) | Section 2.9: the response budget of the mailbox and the directory protocols, the notify attacker row and the notify "Bound today" row are restated for the source-prefix levels of the response shares and the notify streams (base prefix, `/48`, `/32`: eight `/48`s in at least two `/32`s hold either response budget, eight `/48`s in at least three `/32`s hold the 59 notify slots); the read-budget residuals are unchanged. |
| 2026-12-18 | [ADR 0004 §13.3](../adr/0004-crate-graph.md), [ADR 0028 §2.5.5](../adr/0028-where-rules-and-ports-live.md), [ADR 0008 §2.13](../adr/0008-keystore-second-factor.md) and [ADR 0001 §2.5.1](../adr/0001-seed-and-identity-derivation.md) | The calls that only the key protection may make (create, unlock and re-wrap of a root key, `Unlocked::into_parts`, the key file items that edit the attempt list, the T1 store constructor) take a charter that only `pigeon-key-protection` makes, and `DeviceAuthKey::sign` is crate-private; the hand-copied lint rows of the key-protection, device-key, root-key, seed and listing-grant families are deleted, so the compiler holds those claims. The `Seed::provision_into` row is deleted: the seeds that a member can provision are the seeds it can hold. No residual changes. |
| 2026-12-18 | [ADR 0034 §2.4](../adr/0034-node-peerid-proof-of-work.md#24-d-where-the-proof-travels-and-when-a-peer-checks-it) | Section 3.1, the Sybil bullet: the proof check on the node connection is stated as built (what is checked, on which connections, the deadline and the client class); the DHT-only class stays not built. Section 2.9, the client rows of "Residual, transport receive windows of the client connection" and of the notify-stream paragraph: `Vc` is 3 (two request streams and the notify stream; the node opens none), with the figures recomputed (3 452 512 B per TCP connection, 2 752 896 B per QUIC connection, 669 787 328 B and 534 061 824 B at 194 connections). No other text changed |
| 2026-12-18 | [ADR 0021 §2.7.1](../adr/0021-mailbox-write-permission.md#271-a-strangers-first-message-the-intro-queue-values-and-rules), [ADR 0021 §2.3.1](../adr/0021-mailbox-write-permission.md#231-registration-values-and-rules) and [ADR 0025 §2.6.6](../adr/0025-device-linking-bundle.md#266-limits) | Section 2.9, "Intro queue flood": the intro share, the sub-cap of a queue and the linking reserve count a native IPv6 source at its `/48` and `/32` (a restated paragraph beside the text that stays as signed: a fill of the intro budget needs at least 60 `/48`s in at least 15 `/32`s, a fill of one queue 4 `/48`s in at least 2 `/32`s, a fill of the linking reserve 4 `/48`s in at least 2 `/32`s). Section 2.9 stays otherwise unchanged. |
| 2026-12-18 | — | Section 2.1: a node typed as a name and a port. A table row for whoever controls the name lookup at the first connection, and a paragraph with the client rules (the name and port grammar, the check of every resolved address, the node id learned once from the authenticated handshake and kept in the stored address, the refusal of a different id until it is accepted) and the first-use residual. The lookup at every start is stated there |
| 2026-12-18 | [ADR 0008 §2.3 rule 7 (b)](../adr/0008-keystore-second-factor.md#23-tiers-and-the-fallback-without-hardware) | Section 2.2, "Platforms": a "macOS state" bullet names what ran on a real Mac and the open gaps (the Keychain adapter's unlock, lock and upgrade paths, the command-line client from a Mac, a native build of the repository on a Mac), and that Macs keep tier T1 until the platform release. The quoted T1 sentence of section 2.3 and both "T1 on macOS" heads say what ran on a Mac. The desktop client paragraphs say the client runs on Linux and that no macOS build is supported. No other text changed |
| 2026-12-18 | [ADR 0021 §2.0](../adr/0021-mailbox-write-permission.md#20-the-node-and-its-mailboxes-the-head-rules) | Section 2.9, "IPv6 grouping": restated now that every limit keyed by the source prefix counts a native IPv6 source at its base prefix, `/48` and `/32`; the open-challenge share has caps of 16, 16 and 64 and drops inside the full group, and the allocations needed to hold the 65536 open challenges are stated (4096 `/48`s in at least 1024 `/32`s) and so is the displacement of one reader (15 other `/56`s of its `/48`, 63 other `/48`s of its `/32`). The signed text is unchanged |
| 2026-12-20 | [ADR 0034](../adr/0034-node-peerid-proof-of-work.md), [ADR 0036](../adr/0036-mailbox-new-message-notice.md) and the networks design, 4.3.1 | Section 2.1: the first-use residual is inherent and says why; a residual for a node that joined from one invitation (the attacker, the bound today, the closer). Section 2.9, "Intro queue flood": the closer says the source-group limits are built. Section 2.12: the node proof of work and the notify subscribes are built. Section 3.1: the peer cache and the addresses in invitations are built. No other text changed |
| 2026-12-20 | - | Section 2.1: a contact card, an invitation or a linking code can no longer make the client dial loopback or the local network. The addresses that the person did not type pass the dial filter on every resolved address; a setting, off by default, admits RFC 1918, ULA and CGNAT; the typed nodes keep loopback and LAN. |
| 2026-12-21 | [ADR 0028 §2.10](../adr/0028-where-rules-and-ports-live.md#210-the-local-chat-history) and [ADR 0021 §2.6.2](../adr/0021-mailbox-write-permission.md#262-durable-outbox-sender-side) | Section 2.1, row "A contact or stranger who fills the profile to slow the unlock": the queued-bytes maximum of the outbox is 32 MiB instead of 64 MiB, and the page of the 1 000 ms sum is the delivery asked by the lasting id of the rows and a page reads the state of a queued or pending copy from its name, never its value (measured on the full profile: open plus that page plus a send 834 ms at the default caps and 895 ms at the range maximum when each row lists 127 copies that a node took, whose records are read in one range for each account; the page of the conversation list is 16 conversations, 841 ms and 881 ms for its slowest shape; contacts with long key lists and the list of the open message requests are outside these figures and are closed in milestone MMAC) |
| 2026-12-22 | [ADR 0027 §10](../adr/0027-own-device-list-change-notice.md) and [ADR 0021 §2.14](../adr/0021-mailbox-write-permission.md#214-cost-per-write-on-the-node) | Section 2.6: the own list is checked once at the unlock too, before the first message goes out, and the nodes that defeat that check are named (one that cannot be reached, refuses, stays silent for over 10 s or serves an old list). Section 2.9, "Residual, transport receive windows of the client connection" and its copy in the notify-stream paragraph: the re-checks run side by side, at most 64 at once, so the client holds at most 258 connections (194 before): 890 748 096 B on TCP and 710 247 168 B on QUIC. No other text changed |
| 2026-12-22 | [ADR 0021 §2.16.1](../adr/0021-mailbox-write-permission.md#2161-where-a-put-goes-values-and-rules) | Section 2.1: the nodes of a card that served the records the contact holds after the add are kept with the contact, also after a restart: what they learn, what they can and cannot do, the bound and the closers. The sentence on the target of a held contact names the kept nodes. No other text changed |
| 2026-12-22 | [ADR 0008 §2.3 rules 3 and 7 (b)](../adr/0008-keystore-second-factor.md#23-tiers-and-the-fallback-without-hardware) | Section 2.2, "Platforms", and section 2.3, the quoted T1 sentence and "T1 on macOS": a macOS build without an Apple-issued signature sets up no Keychain key and makes a password-only profile (T2). The earlier text said that an unsigned build passes the partition check; on a real Mac an ad-hoc build was refused the item of another one. "T1 on macOS" also says that a build that cannot read the item of another build can delete it. No other text changed |
| 2026-12-22 | [ADR 0028 §2.9](../adr/0028-where-rules-and-ports-live.md#29-the-owned-handle-the-owner-thread), [ADR 0028 §2.10](../adr/0028-where-rules-and-ports-live.md#210-the-local-chat-history) and [ADR 0027 §2.5](../adr/0027-own-device-list-change-notice.md#25-where-the-code-lives-and-the-event-every-front-end-gets) | Section 2.1, row "A contact or stranger who fills the profile to slow the unlock": the own-device notices are read at the open for their layout alone, a key is checked once for each distinct key of a read, and the reads of the contact notices and of the revoked rows at the unlock are stated outside the measured figure; the cost of the notices is added to the sums of the full profile (896.4 ms the largest, 931.2 ms with the notice list and a page in one go and the two layout reads of the sweep of the own account, whose key checks are outside; added from separate runs, not measured together). Section 2.6 and the M-notice paragraph: the owned handle lists, answers and is woken by the own-device notices. |
| 2026-12-22 | [ADR 0021 §2.6.2](../adr/0021-mailbox-write-permission.md#262-durable-outbox-sender-side) and [ADR 0028 §2.10](../adr/0028-where-rules-and-ports-live.md#210-the-local-chat-history) | Section 2.1, row "Malicious node": a text that a node took is sealed again or ends for lack of an acknowledgement only after the own mailboxes were read to empty; who can delay or falsify that report (the node, a mailbox move, a contact that keeps writing, a second network), the bounds and what closes each. Row "Gateway node": one more read of the mailbox at a resend with a due copy. No other text changed |
| 2026-12-22 | [ADR 0021 §2.7.1](../adr/0021-mailbox-write-permission.md#271-a-strangers-first-message-the-intro-queue-values-and-rules) | Section 2.1: a row for a stranger and the node of the intro queue against a profile that refuses strangers (what the setting drops, what the node can still tell and its closer, and what the setting does not cover) |
| 2026-12-22 | [Desktop client, rule 35a](desktop-client.md#211-revocation-timing) | Section 2.1: row "The own node of a desktop client after an unlock" added: what the retries of waiting messages show the node, and what their order and pace do and do not hide. |
| 2026-12-22 | [Desktop client, rule 36](desktop-client.md#212-no-switch-weakens-protection) | Section 2.7: screen capture protection is stated as it is built: the desktop client has it on macOS only, a browser has none. Section 2.3: what the window shows is readable through the accessibility interface. |
| 2026-12-22 | [Desktop client, rule 35b](desktop-client.md#211-revocation-timing) | Section 2.1: row "The own node of a desktop client while the person uses it" added: a step of the person ends the wait for a message on the client but moves no read of the mailbox, and what can still show the node that the client did something. |
| 2026-12-22 | [ADR 0021 §2.6.1](../adr/0021-mailbox-write-permission.md#261-revocation-of-the-permission-blocking-own-device-revoke-the-rotation-values-and-rules) | Section 2.6: a rotation round that did not complete is tried again while the app stays open (60 s, the wait doubling up to 16 min, with no cap), with the bound of the next attempt and the cases that no number of hours bounds. The residual of a remaining device names the node that does not answer and someone on the network path, and a new residual says what the spacing of the retries shows. No other text changed |
| 2026-12-22 | [ADR 0021 §2.6.2](../adr/0021-mailbox-write-permission.md#262-durable-outbox-sender-side) and [ADR 0028 §2.10](../adr/0028-where-rules-and-ports-live.md#210-the-local-chat-history) | Section 2.1, row "Malicious node": the acknowledgement of the first copy of a text ends a second seal that is still queued, and at its age limit that seal waits for the empty read of the own mailboxes. "The optional retention of the local history": which copies hold a row, and the run of an open whose node refuses its reads. No other text changed |
| 2026-12-22 | [ADR 0025 §10, "Verification"](../adr/0025-device-linking-bundle.md#10-devices-the-user-steps) and [ADR 0021 §2.5](../adr/0021-mailbox-write-permission.md#25-the-write-permission-of-a-mailbox) | Section 2.1: a row for an account that is marked changed before it is accepted. Section 2.12, "False identity conflict" with "The mark and the Verified bit are per device": an account marked changed before the user accepted it does not become an accepted correspondent until its safety number is reconfirmed; before this change it was accepted with a warning. The warning alone is left for an account accepted before the mark. A text whose send reached no node is kept only for an accepted correspondent (ADR 0021 §2.6.2, "Pending"). No other text changed |
| 2026-12-22 | [ADR 0021 §2.16.1](../adr/0021-mailbox-write-permission.md#2161-where-a-put-goes-values-and-rules) | Section 2.1: an address that someone else wrote, that the dial filter refuses and that names the one node the person typed is reached at the typed address, except the address in a linking code; what the own node sees, and the two cases not covered. The add asks the nodes of a card at the same time, and the residual of the kept nodes says what an author can still learn from the order of later requests, and its closer. Section 2.9, "Residual, transport receive windows of the client connection" and its copy in the notify-stream paragraph: an add opens at most three connections at once, so the client holds at most 259 (258 before): 894 200 608 B on TCP and 713 000 064 B on QUIC. No other text changed |
| 2026-12-22 | [ADR 0021 §2.3 and §2.5.1](../adr/0021-mailbox-write-permission.md#251-the-write-permission-holders-grants-accepting-a-grant-the-store-rules-values-and-rules) | Section 2.1, "Residual, a node move": another address of the same node, by the peer id that the handshake proved, is not a move. The registration and the write key stay, and a contact that holds the grant takes the new address. No other text changed |
| 2026-12-22 | [ADR 0021 §2.5.3 and §2.15](../adr/0021-mailbox-write-permission.md#253-module-notes-own-mailboxes-received-grants-correspondents-grant-fan-out-the-payload-the-proofs-and-the-wire-forms) | Section 2.1, "Residual, a node move": each contact device whose grant this device holds is told of the new address by one message through its intro queue, tried again while the app is open (60 s, the wait doubling up to 16 min). No other text changed |
| 2026-12-22 | [ADR 0030 §1](../adr/0030-usernames.md#1-what-a-username-is-as-built) and [ADR 0011 §2.2](../adr/0011-identity-signing-domains.md#22-records-and-their-domains) | Section 1, the row on the name key of a network: a handle record names the index it is signed for, so a copy cannot list an account by name or withdraw its full handle. The row also says that a withdrawal is readable under the name key until it expires, and it states the case that stays open: an old name-key entry at a node that does not hold the withdrawal or hides it, at most 90 days, closed for honest nodes by the replication of milestone M2.5b. |
| 2026-12-22 | [ADR 0021 §2.7.1](../adr/0021-mailbox-write-permission.md#271-a-strangers-first-message-the-intro-queue-values-and-rules) and [ADR 0028 §2.10](../adr/0028-where-rules-and-ports-live.md#210-the-local-chat-history) | Section 2.1: the texts of a message request are stored with the request, bounded at 65 536 charged bytes for each of 64 requests (4 MiB of text of strangers), and are part of the measured open; only a stored text is acknowledged at the acceptance; an eviction takes the unread texts with it. Section 2.2: a text of a request enters the chat only when the list served for the acceptance names its device. The exception of the acknowledgement without a row is left for an accepted contact only. No other text changed |
| 2026-12-22 | [ADR 0021 §2.6.2](../adr/0021-mailbox-write-permission.md#262-durable-outbox-sender-side) | Section 2.1, row "Malicious node": a second seal that is still queued is sent, and ends at its age limit, only after the empty read of the own mailboxes, so a node that refuses it for good no longer ends it before that read. The entry "Intro queue flood": a sender with no ticket or no room keeps its first messages queued, up to the age limit. No other text changed |
| 2026-12-22 | [Desktop client, section 1](desktop-client.md#1-scope-and-status) | Section 2.2, "macOS state": what has been built and run on a Mac is named: some tests, test builds of the desktop client with their window open, and a release build with its local bundle, of which no window was opened. The whole test suite has not been run there. No other text changed |
| 2026-12-23 | [ADR 0028 §2.10](../adr/0028-where-rules-and-ports-live.md#210-the-local-chat-history) and [ADR 0011 §2.6.7](../adr/0011-identity-signing-domains.md#267-module-notes-the-stored-forms-and-rules-of-the-identity-records-sessions-and-first-messages-cratesstore-cratescore) | Section 2.1, row "A contact or stranger who fills the profile to slow the unlock": the unlock, the conversation page and the sweep of revoked keys check no device key of a contact that they do not use, so a full key list costs its bytes (measured: 287 ms in place of 11.6 s for 64 requests and 16 accepted contacts); the unlock is still not bounded against that fill. One worst request stores 473 267 bytes, not 510 556. A stored contact whose only fault is a device key that is not canonical holds up no other account. |
| 2026-12-23 | [ADR 0028 §2.10](../adr/0028-where-rules-and-ports-live.md#210-the-local-chat-history) | Section 2.1, row "A contact or stranger who fills the profile to slow the unlock": the list of the message requests reads the contacts of one page and checks no device key; its largest page is measured (133 ms) and no longer named as outside the figure. |
| 2026-12-23 | [ADR 0011 §2.6](../adr/0011-identity-signing-domains.md#264-identity-records-values-and-rules), [ADR 0027 §2.4](../adr/0027-own-device-list-change-notice.md#24-the-notices) and [ADR 0028 §2.10](../adr/0028-where-rules-and-ports-live.md#210-the-local-chat-history) | Section 2.1, row "A contact or stranger who fills the profile to slow the unlock": the rows of revoked keys of the contacts are swept before their first use and no longer in the unlock; a send permit and the sweep of the own account check no key of the observed set but the hits of the sweep; the own account, the request texts and 16 contacts at the largest record are part of the measured fill (954 ms); what still grows with the number of accepted contacts, and the cost of the check of the own list, are named with their measured cost. |
| 2026-12-23 | [ADR 0021 §2.7](../adr/0021-mailbox-write-permission.md#27-a-strangers-first-message-the-intro-queue) | Section 2.1, row "Stranger who sends first messages, and a node that replays them": the limit "a message with no text can bring back an empty request" is gone, because such a first message is refused with nothing stored, and the tests that pin it are named. No other text changed |
| 2026-12-22 | [ADR 0027 §2.4](../adr/0027-own-device-list-change-notice.md#24-the-notices), [ADR 0030](../adr/0030-usernames.md) and [Security rules of the desktop client](desktop-client.md) | Section 1, "Not built": what the desktop client does with usernames (it finds, lists as not verified and adds) and what is still not built. Section 2.6, "Detection": the desktop client shows each own-device notice until it is answered and locks when it reads that this device was removed, which waits for the calls asked before it. Section 3.1: the correlation bullet names the choice of the network as not built. No other text changed |
| 2026-12-23 | [ADR 0002 §2.10, R3](../adr/0002-password-kdf.md#210-memory-hygiene-summary-and-accepted-risks) | Section 2.4: R3 covers typed secrets, the shown seed and message text in the buffers of the desktop client and of the helper processes of its webview. The paragraph on the desktop client says what is not wiped and no longer says that this residue is in no accepted risk. No other text changed |
| 2026-12-23 | [ADR 0008 §3](../adr/0008-keystore-second-factor.md#3-consequences) | Section 2.3, "T1 on Linux, another Secret Service provider": the failure has the reason `Temporary(AnotherStore)`, the unlock screen of the desktop client says that a different key store answered, "Retry" stays offered, and only a confirm makes "Restore from seed" the suggested action. One more sentence says what was tried on macOS. No other text changed |
| 2026-12-23 | [ADR 0014 §2.9](../adr/0014-identity-record-transport.md#29-replay-and-rollback-version-floors), residual R9 | Section 2.2: a removal reaches only the node of the command, so a node that served the account before confirms the removed device until lists are copied between nodes or the owner runs `publish-device-list` with the address of that node; test `a_removal_published_to_a_node_that_served_the_account_reaches_the_contact_that_asks_it`. No other text changed |
| 2026-12-23 | [ADR 0030 §2.1 to §2.3](../adr/0030-usernames.md#21-the-refusal-order) | Section 1, the squat row: a closed node takes a new username only from an account that holds a place and only in a served network; a withdrawal under a reserved name is taken only over a held entry. No other text changed |
| 2026-12-23 | [ADR 0028 §2.10](../adr/0028-where-rules-and-ports-live.md#210-the-local-chat-history) | Section 2.1, row "Contact who sends a text": the place up to which the user read a conversation stays on the device and no message carries it. No other text changed |
| 2026-12-23 | [Desktop client, rule 36](desktop-client.md#212-no-switch-weakens-protection) and [ADR 0004 §6, item 5](../adr/0004-crate-graph.md) | Section 2.3: on Linux the web process of the desktop client runs in the sandbox of WebKitGTK, and the network process does not; a system that cannot run the sandbox gets no client. Section 2.4: what keeps the memory of a helper process out of a dump after a crash on Linux. No other text changed |
| 2026-12-23 | [Security rules of the desktop client](desktop-client.md), rules 12 and 13 | Section 2.1, the squat row and "Not built", section 2.12 (the 80-bit suffix) and section 3.1 (usernames): the client screens and the label "Not verified" are built, the marks for a name that several accounts share are not, and what a contact that takes the name of another contact can and cannot do. No other text changed |
| 2026-12-23 | [ADR 0011 §2.6.7](../adr/0011-identity-signing-domains.md#267-module-notes-the-stored-forms-and-rules-of-the-identity-records-sessions-and-first-messages-cratesstore-cratescore) and [ADR 0021 §2.5](../adr/0021-mailbox-write-permission.md#25-the-write-permission-of-a-mailbox) | Section 2.2: one paragraph on the two facts the profile keeps of each contact, how it was added and whether a text of it was stored here. Section 2.12, "A mark refuses an account that was not accepted yet": the comparison is reachable for an account with no message request. Section 2.6, "The bound in force": a rotation round ends when every grant-only message of it had its turn, not when the messages are queued; the behaviour did not change. No other text changed |
| 2026-12-23 | [Security rules of the desktop client](desktop-client.md#26-what-the-app-leaves-on-disk), rule 25 | Section 2.2: one paragraph, "Signs that the app was used": what the disk shows without the password, the files and folders that macOS keeps for the app included and the settings file. No other text changed |
| 2026-12-23 | [ADR 0012 §7, item 9](../adr/0012-crypto-agility-and-pq-roadmap.md#7-alternatives-rejected) and [ADR 0004 §6](../adr/0004-crate-graph.md#6-cryptographic-toolkits-below-other-crates) | Section 2.12, "Transport metadata": the key-exchange half is closed over TCP and QUIC (libp2p TLS with X25519MLKEM768 alone; Noise is gone). What stays open: the classical authentication, and the category of ML-KEM-768, a new residual. Section 2.9: a new residual, the CPU of TCP handshakes; no TLS session is kept to resume, so a closed connection leaves no certificate in memory. The `SSLKEYLOGFILE` item: the TLS copy that Pigeon builds installs no key log, and the start-up refusal stays |
| 2026-12-23 | [ADR 0003 §4](../adr/0003-private-network-transport.md#4-consequences) | Section 2.1: what a private network admits until the certificate half of the membership gate exists (every holder of the network key over TCP; QUIC and circuit relay denied to everyone), and how long a leaked key admits its holder. Section 2.15: the attack "connection of a member over a transport that is not allowed" is built for every transport but TCP, with no exception for members. Section 3: the deny half of the gate is built. No other text changed |
| 2026-12-23 | [ADR 0031 §7](../adr/0031-node-key-at-rest.md#7-residuals) and [ADR 0003 §4](../adr/0003-private-network-transport.md#4-consequences) | Section 2.8 and section 3: the `pnet` key of a private network is built and loaded from its sealed file, and the copies that libp2p-pnet keeps are in residual R4. No value of an ADR changed |
| 2026-12-23 | [ADR 0021 §2.0](../adr/0021-mailbox-write-permission.md#20-the-node-and-its-mailboxes-the-head-rules) and [ADR 0003 §1](../adr/0003-private-network-transport.md#1-context) | Section 1, "Not built": the row of the network scanner is built for TCP. Section 2.1: a new stated residual, the places of a private network. Section 2.9: the numbers of the established slots, the IPv6 `/32` and the notify slots on a node with private networks, and the handshake pool of each of them; the CPU of TCP handshakes also covers a private network against a source with recorded traffic |
| 2026-12-23 | [ADR 0038](../adr/0038-client-access-to-the-networks-of-a-node.md) | Section 2.1: a new row, private networks on one node as their clients see them. Section 2.9: the page caches of the stores of private networks in the memory sum. Section 3: the network scope of a connection, the empty set of stores with its refusal floor and the refusal from memory are custom constructions; section 3.1: what to check in them. Section 1, the squat row: the share of the usernames is a part of the stored bytes of each network, and `--served-network` is gone |
| 2026-12-24 | [ADR 0021 §2.5.3](../adr/0021-mailbox-write-permission.md#253-module-notes-own-mailboxes-received-grants-correspondents-grant-fan-out-the-payload-the-proofs-and-the-wire-forms) and [ADR 0028 §2.10](../adr/0028-where-rules-and-ports-live.md#210-the-local-chat-history) | Section 2.1, the history that fills the disk and the unlock time: a text is at most 60 000 bytes, for the sender and for the reader, so a contact needs more messages to fill a conversation. The bounds in bytes and the size classes of the blobs did not change. No other text changed |
| 2026-12-24 | [ADR 0028 §2.10](../adr/0028-where-rules-and-ports-live.md#210-the-local-chat-history) and [ADR 0021 §2.6.2](../adr/0021-mailbox-write-permission.md#262-durable-outbox-sender-side) | Section 2.1, the time of an unlock: the outbox holds the unsent texts as well, inside the caps it had, and the full profile was measured again with them and with texts of 60 000 bytes: at most 885 ms with the slowest page and a send. No cap and no threshold changed |
| 2026-12-23 | [ADR 0021 §2.5.3](../adr/0021-mailbox-write-permission.md#253-module-notes-own-mailboxes-received-grants-correspondents-grant-fan-out-the-payload-the-proofs-and-the-wire-forms) and [ADR 0028 §2.10](../adr/0028-where-rules-and-ports-live.md#210-the-local-chat-history) | Section 2.1, the history that fills the disk and the unlock time: a text is at most 60 000 bytes, for the sender and for the reader, so a contact needs more messages to fill a conversation. The bounds in bytes and the size classes of the blobs did not change. No other text changed |
| 2026-12-23 | [Security rules of the desktop client](desktop-client.md), rules 11 and 13 | Section 2.1, the squat row and "Not built", section 2.12 (the 80-bit suffix) and section 3.1 (usernames): the desktop client marks the accounts that are shown by the same name and warns where the person decides about one of them; what a contact that takes the name of another contact can still do, and that the mark "Not official" is not built. No other text changed |
| 2026-12-24 | [ADR 0021 §2.16.1](../adr/0021-mailbox-write-permission.md#2161-where-a-put-goes-values-and-rules), item 2 | Section 2.1, "Residual, a node move": the whole limit of today. A contact that holds the old grant refuses the one for the new node, because the move does not raise the version, so it goes on writing to the old node; when each such text ends as failed at its sender; and the residual closes in milestone M2.6b. The behaviour did not change. No other text changed |
| 2026-12-24 | [ADR 0023 §1](../adr/0023-node-reclaim-and-administrator-replacement.md#1-context) and [ADR 0001 §2.5.2](../adr/0001-seed-and-identity-derivation.md#252-recovery) | Section 2.6, "Reclaiming nodes and network administration": node ownership and network administration are stated as designed and not built, and the seed-exposure guide of the desktop client does not speak of them until milestone M3. Section 2.13, point 4: that guide is built in the desktop client. No other text changed |
| 2026-12-24 | [ADR 0002 §2.10, R3](../adr/0002-password-kdf.md#210-memory-hygiene-summary-and-accepted-risks) | Section 2.4, the paragraph on the desktop client: the client does not wipe the blocks that code other than Rust frees on Linux; the page no longer says that it cannot. No other text changed |
| 2026-12-24 | [ADR 0021 §2.6.2](../adr/0021-mailbox-write-permission.md) and [ADR 0028 §2.10](../adr/0028-where-rules-and-ports-live.md#210-the-local-chat-history) | Section 2.1, the row on slowing the unlock: the figures of the fill in which a record of a copy that waits for its acknowledgement is 76 bytes: an open of 712.1 ms and a largest sum of 900 ms, 902 ms with the local names and trust records, so 98 ms are left. An open as slow as the slowest of an earlier fill passes the 1 000 ms. No other text changed |
| 2026-12-24 | [ADR 0011 §2.6](../adr/0011-identity-signing-domains.md#when-an-addition-is-counted) and [ADR 0028 §2.10](../adr/0028-where-rules-and-ports-live.md#210-the-local-chat-history) | Section 2.1, new paragraph "A new device of a contact": a verified list that names a device this device did not know gives a stored notice with a count; what the notice does not say and what it does not catch are listed. One worst request stores 473 280 bytes, 13 more than before, and the unlock checks no key for them |
| 2026-12-24 | [Security rules of the desktop client](desktop-client.md), rule 13 | Section 2.1, "Not built": the desktop client puts the mark "Not official" on an account that is not verified and has a name that looks like the name of the app or like a reserved name; what that mark does not find. No other text changed |
| 2026-12-24 | [Security rules of the desktop client](desktop-client.md), rule 19 | Section 2.1: a new row, what a node learns that is asked for an account and then not used, and row "Malicious node": a node can say that it holds an account it does not serve. No other text changed |
| 2026-12-24 | [ADR 0021 §2.6.2](../adr/0021-mailbox-write-permission.md#262-durable-outbox-sender-side) | Section 2.1, row "Malicious node": a text that a front end has not handed to a send yet is in the profile from the press of Send on, so a node that stays silent, a close or a crash cannot make it vanish; it reads as not sent and only the user sends it. No other text changed |
| 2026-12-24 | [ADR 0002 §2.10](../adr/0002-password-kdf.md#210-memory-hygiene-summary-and-accepted-risks) and [ADR 0021 §2.6.2](../adr/0021-mailbox-write-permission.md#262-durable-outbox-sender-side) | Section 2.1, row "Contact who sends a text, and the node of that contact's mailbox": an acknowledgement always says that the text was stored, the exception of a sender that no list confirmed is gone; row "Node serving a record or bundle fetch": the fetch at receive time is stated, with its repeats while no node answers. Section 2.2: a message of a contact whose list no node serves waits at the node for at most 10 minutes, then it is shown once with no sender. No other text changed |
| 2026-12-24 | [ADR 0014 §2.6.1](../adr/0014-identity-record-transport.md#261-values-and-rules) and [ADR 0025 Appendix A](../adr/0025-device-linking-bundle.md#transitions-of-the-own-static-prekey-pair) | Section 2.1: a new row for a node or a sender that makes a device keep its old prekeys longer. A retired key is wiped once every own queue was read to the end 30 days after its stamp, and from 60 days after its stamp whatever was read. Row 'A contact or stranger who fills the profile to slow the unlock': the time until the entries of a retired pair leave is about 60 to 180 days, not about 90. No other text changed |
| 2026-12-24 | [ADR 0021 §2.6.2](../adr/0021-mailbox-write-permission.md#262-durable-outbox-sender-side) | Section 2.1, row "Stranger who sends first messages, and a node that replays them": a text on a session that a delete removed is sealed again by its sender on a new session and makes a new request. New row "Contact the user deleted": what that person can learn. Row "Malicious node": hidden acknowledgements cost one new session state for each contact device and re-seal wait. No other text changed |
| 2026-12-24 | [ADR 0014 §2.6.1](../adr/0014-identity-record-transport.md#261-values-and-rules) and [ADR 0025 §10](../adr/0025-device-linking-bundle.md) | Section 2.1: a new row for a node that refuses the directory connection after a rotation. The prekeys are rotated and refilled at an open and then once every 24 hours while the profile stays open, a missing directory connection is dialled again once a day, and a step whose connection could not be opened starts no wipe. On a removed device the first look after the removal stamps the pair. The row before the new one points to it for a pair with no stamp. No other text changed |
| 2026-12-24 | [ADR 0021 §2.6.2](../adr/0021-mailbox-write-permission.md#262-durable-outbox-sender-side) | Section 2.1, row "Malicious node": a text written before the own node was reached since the start is kept on what the profile last knew and sealed only after the list, the identity mark and the standing of the own device were read again; the node sees how many texts waited, not when they were written. No other text changed |
| 2026-12-24 | [ADR 0021 §2.13.1](../adr/0021-mailbox-write-permission.md#2131-connections-the-two-connection-rule-values-and-rules) | Section 2.9: a device holds 2 connections to a node at rest and at most 7, not at most 2; the sum of the client connections counts a waiting linking offer (260). No limit of the node changed. |
| 2026-12-24 | [ADR 0021 §2.6.2](../adr/0021-mailbox-write-permission.md#262-durable-outbox-sender-side) | Section 2.1, row "Contact who sends a text, and the node of that contact's mailbox": a new session that the contact starts brings the waiting texts of this device at once, once each, and when no random delay holds them. Row "Contact the user deleted": when a text on the removed session comes back before the re-seal wait. No other text changed |
| 2026-12-24 | [ADR 0027 §4](../adr/0027-own-device-list-change-notice.md#4-residual-risks) and [Security rules of the desktop client](desktop-client.md), rule 34b | Section 2.10, "After the link": the desktop client shows each own-device notice until it is answered; the full screen with the history of the answered notices, and the events for bots, stay planned for milestone M4 |
| 2026-12-24 | [Desktop client, section 1](desktop-client.md#1-scope-and-status) | Section 2.2, "macOS state": the local bundle of the client was opened on a Mac, on an empty profile with no account and not from the Finder; what its page showed was not checked. No other text changed |
| 2026-12-24 | [Desktop client, section 2.9](desktop-client.md#29-closing-the-window-and-quitting), rule 30 | Section 2.1, "Residual, the nodes of a card are kept with the contact": the desktop client says before an add, and before the accept of a message request, what the owners of the nodes of the other person see; both texts change with the relay hop of milestone M2.8. No limit and no other text changed |
| 2026-12-24 | [ADR 0011 §2.6](../adr/0011-identity-signing-domains.md#264-identity-records-values-and-rules), point 6.5, and [ADR 0028 §2.10](../adr/0028-where-rules-and-ports-live.md#210-the-local-chat-history) | Section 2.1, row "A contact or stranger who fills the profile to slow the unlock": the deletion of the rows of revoked keys costs by the rows held and no longer by the length of the list, with its measured cost, its caps and what still grows; the largest page of the message requests is measured with the session rows and the notices in the fill (120 ms). No other text changed |
| 2026-12-24 | [ADR 0021 §2.6.1 and §2.15](../adr/0021-mailbox-write-permission.md#261-revocation-of-the-permission-blocking-own-device-revoke-the-rotation-values-and-rules) | Section 2.6: a rotation round ends when a node accepted the new key, and the contacts and the other devices are told afterwards from stored records; a sibling that no node took the message for is asked for again. Section 2.1, another address of the same node: who is told is every active device of a contact with a session, a held grant or a removed device, and what a contact with no trace here learns and when. No other text changed |
| 2026-12-22 | [ADR 0021 §2.6.1](../adr/0021-mailbox-write-permission.md#261-revocation-of-the-permission-blocking-own-device-revoke-the-rotation-values-and-rules) | Section 2.6: the fallback of a sibling whose grant was lost comes with the first design that lets a device write into a sibling's mailbox (not built). No other text changed |
| 2026-12-24 | [ADR 0028 §2.9](../adr/0028-where-rules-and-ports-live.md#29-the-owned-handle-the-owner-thread) | Section 2.1, new residual "New messages wait behind a confirm at silent nodes", and section 2.6: the read that finds that this device was removed waits for no node, because the library answers reads of the profile while another call waits for one |
| 2026-12-24 | [ADR 0021 §2.14](../adr/0021-mailbox-write-permission.md#214-cost-per-write-on-the-node) | Section 2.9: a client keeps at most one page of each source that came while the program did not wait (128.5 MiB for 64 receivers), and one new residual: a line too slow for a full page of 1 MiB in 30 s, and says what a silent node of the intro queue can delay. No limit of the node changed. |
| 2026-12-24 | [ADR 0021 §2.6.2](../adr/0021-mailbox-write-permission.md#262-durable-outbox-sender-side) | Section 2.9: a received write key that waits for the list of its giver lies in the memory of the client for 120 s after its turn began at most. No limit of the node changed. |
| 2026-12-25 | [ADR 0021 §2.14](../adr/0021-mailbox-write-permission.md#214-cost-per-write-on-the-node), [ADR 0003 §4](../adr/0003-private-network-transport.md#4-consequences) and [ADR 0038](../adr/0038-client-access-to-the-networks-of-a-node.md) | Section 2.9: the sums of the client connections with the certificate that each of the 260 keeps (872.3 MiB on TCP, 698.8 MiB on QUIC). Section 2.12, "Transport metadata", and section 3.1: the `pnet` layer, the port registry and the instances of private networks are built, their data plane is not, and what a client lacks for the directory of a private network. No bound changed |
| 2026-12-25 | [ADR 0021 §2.7.1 and §2.15](../adr/0021-mailbox-write-permission.md#215-module-notes-cratessdk) | Section 2.1, another address of the same node: a contact at another node that lost its grant and writes gets the new one from the fan-out, minutes later and not with the answer. No other text changed |
| 2026-12-25 | [ADR 0039](../adr/0039-account-proof-on-a-private-connection.md) | Section 2.1, private networks on one node: a client reaches the directory and the intro queues of a private network with a proof of a member account, and what a member with many devices, a withheld revocation and a stolen device key can do. Section 2.9: the memory sum has the members in memory and all 12 database connections of a set of stores, not 7 (1.94 GiB with the baseline, about 64 MiB left on a 2 GiB host, too little; the guide gives the memory or the limits). Section 3: the proof, the membership check and the members table are custom constructions; section 3.1: what to check in them |
| 2026-12-25 | [ADR 0021 §2.6.2](../adr/0021-mailbox-write-permission.md#262-durable-outbox-sender-side) | Section 2.1: a new row "Node of another network of the same person": a message never leaves the network it was sent in. Row "Malicious node": a due copy needs the empty read of the mailbox of its own network. The row on slowing the unlock: the records with the id of their network cost about 58 ms more (computed). No other text changed |
| 2026-12-25 | [ADR 0038 §2.2](../adr/0038-client-access-to-the-networks-of-a-node.md) | Section 2.1, private networks on one node: what stays after the owner removes an account (its mailboxes, and the first messages of a device that the node could not follow, for 30 days at most) and what an old file of it brings back. Section 2.6 points to it. No bound changed |
| 2026-12-25 | [ADR 0025 §10](../adr/0025-device-linking-bundle.md#10-devices-the-user-steps) | Section 2.2: a removal publishes the new list to one node of every network of the account, no longer to the node of the command alone. New paragraph "A network that does not know a revocation yet", a stated residual: until one node of a network takes the list, the revoked device can still read who is in that network, and the person sees which networks these are. No other text changed |
| 2026-12-26 | [ADR 0025 §10](../adr/0025-device-linking-bundle.md#10-devices-the-user-steps), [ADR 0038 §2.2](../adr/0038-client-access-to-the-networks-of-a-node.md) | Section 2.2, "A network that does not know a revocation yet": a removal reads the newest identity document of the account first, so a network that another device joined is told or named; stated residual, one public node that withholds that document hides the network. Section 2.1, private networks on one node: two documents for one version from two devices, and the older document that other private networks keep. No bound changed |
| 2026-12-26 | [Desktop client, rule 35b](desktop-client.md#211-revocation-timing) | Section 2.1, row "The own node of a desktop client while the person uses it": a step of the person also ends the read before a retry. A request of the client that waits for that read can go out up to about two minutes sooner, at the step; the retry of that turn is left out; and the time of the next read tells in which window of two seconds the step came. No other text changed |
| 2026-12-26 | [ADR 0009 §2.5](../adr/0009-data-plane.md#25-required-work-in-order-the-conditions-of-the-s7-verdict) | Section 2.9, handshake pool: what 16 addresses do to the listener of a private network, with measured figures, and who is kept out. New closer for that listener: handshake slots kept for the addresses of the listed peers. No bound changed |
| 2026-12-26 | [ADR 0025 §10](../adr/0025-device-linking-bundle.md#10-devices-the-user-steps), [ADR 0038 §2.2](../adr/0038-client-access-to-the-networks-of-a-node.md) | Section 2.1, private networks on one node: an old device list in a member file is repaired by the next own-list check of an active device, no longer only by a later revocation, and both commands print the version and the active devices of the list; `identify` tells no listen address in a private network, and what the public instance tells is stated. Section 2.2: a network that serves an older list again is named again; the closer for a recovered device is milestone M3, not M2.6b; what a node learns from that send is stated |
| 2026-12-27 | [ADR 0040](../adr/0040-member-node-forwarding.md) | Member-node forwarding, designed and not built. Section 2.1: the row of the forwarder. Section 2.9: "Forwarding for other nodes filled up". Section 3: the construction. No other text changed and no bound changed |
| 2026-12-27 | [ADR 0001 §2.15](../adr/0001-seed-and-identity-derivation.md) | New section 2.5.1: what the start-up self-test detects and what it does not. |
| 2026-12-27 | [ADR 0021 §2.0](../adr/0021-mailbox-write-permission.md#20-the-node-and-its-mailboxes-the-head-rules), [ADR 0003 §3.3.1](../adr/0003-private-network-transport.md#331-denial-of-service-on-quic) | Section 2.9, "QUIC Initial flood" and "Residual, QUIC listener turned on by its owner" (restated): QUIC handshakes have 256 slots and a share per source of their own, at most 256 attempts wait, and the node guide holds a tested firewall rule for Initials. Spoofed Initials no longer take a TCP slot or a TCP share, so "Handshake pool and established slots" and "Residual, half-open and established connections" are about TCP alone. Measured numbers with the hybrid key exchange replace those of X25519 alone. Sections 2.1 and 3.1 point to the rule |
| 2026-12-27 | [ADR 0021 §2.0](../adr/0021-mailbox-write-permission.md#20-the-node-and-its-mailboxes-the-head-rules) | Section 2.9, "With private networks" and "Residual, half-open and established connections": a private network keeps two handshake slots for each address in its `--private-peer` list, outside the shares of a prefix, with measured figures. What stays open: an address that is not listed or has changed, and a host that shares a listed address. The quoted residual and its numbers did not change |
| 2026-12-27 | [ADR 0009 §2.1](../adr/0009-data-plane.md#21-the-protocol) | Section 3: the block proofs and the manifest of the data plane are a custom construction; the check of each block is built, and no node serves blocks yet. No other text changed and no bound changed |
| 2026-12-27 | [ADR 0034 §2.4](../adr/0034-node-peerid-proof-of-work.md#24-d-where-the-proof-travels-and-when-a-peer-checks-it) | Section 2.9: a connection that this node opened in the listener role counts as an incoming one everywhere. No other text changed and no bound changed |
| 2026-12-27 | [ADR 0009 §2.9](../adr/0009-data-plane.md#29-the-block-protocol-request-answer-and-download) | Section 3: the request and answer that carry the blocks and their proofs are part of that custom construction and are built; no node serves blocks yet. No other text changed and no bound changed |
| 2026-12-27 | [Node guide](../guide/node.md#nodes-behind-a-router-and-the-circuit-relay) | The relay of a node, off by default. Section 2.1: the row of the circuit relay. Section 2.9: "The circuit relay" with the residuals RL1 and RL2. Section 3: the construction. No other text changed and no bound changed |
| 2026-12-27 | [ADR 0003 §3.3.1](../adr/0003-private-network-transport.md#331-denial-of-service-on-quic), [ADR 0009 §2.5](../adr/0009-data-plane.md#25-required-work-in-order-the-conditions-of-the-s7-verdict) | Section 2.9, "QUIC Initial flood" and "Residual, QUIC listener turned on by its owner" (restated): the node answers an Initial of a source that has not shown its address with a Retry packet, so a spoofed Initial costs no key exchange and takes no handshake slot. The firewall rule has no limit over all sources any more. The measured numbers are those with Retry, and the one closer left is the distributed run before Gate M5. Sections 2.1 and 3.1 say the same |
| 2026-12-28 | [ADR 0003 §3.3.1](../adr/0003-private-network-transport.md#331-denial-of-service-on-quic), [ADR 0009 §2.5](../adr/0009-data-plane.md#25-required-work-in-order-the-conditions-of-the-s7-verdict) | Section 2.9, "QUIC Initial flood" and "Residual, QUIC listener turned on by its owner" (restated): the QUIC listener no longer asks the kernel to merge packets, which let one real address pass the firewall rule. New: "Residual, a sender on the same machine passes the firewall rule for QUIC". The text of the measured numbers says that they come from a test server between containers. Section 3.1 says the same |
| 2026-12-28 | [ADR 0009 §2.10](../adr/0009-data-plane.md#210-objects-of-a-node), [ADR 0001 §2.15](../adr/0001-seed-and-identity-derivation.md) | Section 2.8: "Large objects at rest", with the residual of a removed object. Section 3: the file in which a node keeps its proofs is part of the block proofs. Section 2.5.1: the start-up self-test has a seventh answer, for BLAKE3. No bound changed |
| 2026-12-28 | [ADR 0040](../adr/0040-member-node-forwarding.md) | Member-node forwarding is built: the forwarder, off by default, and the two ends, which no node runs yet. Section 2.1, the row of the forwarder, section 2.9, "Forwarding for other nodes filled up", and section 3 say so. Section 2.9, "With private networks": which connections of a private network stay open. No bound changed |
| 2026-12-28 | [Node guide](../guide/node.md#nodes-behind-a-router-and-the-circuit-relay) | What a connection through a relay may carry and cost at the node that it reaches. Section 2.1: the row of the circuit relay. Section 2.9: "The circuit relay", the limits at the end of a circuit. Section 3: the closed list of protocols is built. No other text changed and no bound changed |
| 2026-12-28 | [Node guide](../guide/node.md#nodes-behind-a-router-and-the-circuit-relay), [ADR 0009 §2.8](../adr/0009-data-plane.md#28-bulk-streams-how-many-and-what-a-full-node-does) | A node that nobody can reach asks relays for a place. Section 2.1: the row of the circuit relay, who picks a relay. Section 2.9: "The circuit relay", whom a node asks and what its relay streams cost, a guest on a new connection, and the new residual RL3. Section 3: the rule on the bulk places is built. No other text changed and no bound changed |
| 2026-12-28 | [ADR 0009 §2.10](../adr/0009-data-plane.md#210-objects-of-a-node), [ADR 0021 §2.14](../adr/0021-mailbox-write-permission.md) | A node with a store cap serves its objects to other nodes. Section 2.9: "The bytes of a day for stored objects used up", "With private networks" (what the instance serves and which connections stay open), the memory of serving, and the lower rate that holds the receive windows with bulk streams. Section 3: the charge to three keys. No other bound changed |
| 2026-12-28 | [Node guide](../guide/node.md#nodes-behind-a-router-and-the-circuit-relay), [ADR 0034 §2.4](../adr/0034-node-peerid-proof-of-work.md#24-d-where-the-proof-travels-and-when-a-peer-checks-it) | Two nodes that met through a relay open a direct connection. Section 2.1: the row of the circuit relay, and a new row for a node that asks for a direct connection. Section 2.9: "Hole punching" with the residual HP1, and the protocols on a relayed connection in "The circuit relay". Section 3: the wrapper around `libp2p-dcutr`. No other text changed and no other bound changed |
| 2026-12-28 | [ADR 0009 §2.10](../adr/0009-data-plane.md#210-objects-of-a-node), [ADR 0021 §2.14](../adr/0021-mailbox-write-permission.md) | The owner of a node can order it to pull an object from other nodes. Section 2.8: `objects.db` holds the addresses of an order until its pull ends. Section 2.9: new "The connections of a pull", the dials in "With private networks", and the 12 MiB of a pull. Section 2.1, the row of the forwarder, and section 3: a node asks for blocks now, over direct connections only. No other bound changed |
| 2026-12-28 | [ADR 0040](../adr/0040-member-node-forwarding.md), [ADR 0009 §2.10](../adr/0009-data-plane.md#210-objects-of-a-node) | A pull goes through a forwarder when no direct connection leads to a node of its order, and a node with objects serves them on the paths that come over its links. Section 2.1: the row of the forwarder. Section 2.9: "Forwarding for other nodes filled up", and "The connections of a pull" (the relays that an order names, one round of hole punching, what a forwarder learns). Section 3: the construction is in use. No bound changed |
| 2026-12-29 | [ADR 0009 §2.2](../adr/0009-data-plane.md#22-transport-per-network) | Section 3.1, the data-plane bullet: the speed of 1 to 4 TCP connections to one node under 1% loss is measured, with and without `pnet`. A download uses one connection to a node, so a pull from one node misses the 2× criterion. No bound changed |
| 2026-12-29 | [ADR 0008 §2.2](../adr/0008-keystore-second-factor.md#22-macos-secure-enclave-factor), [ADR 0008 §2.10](../adr/0008-keystore-second-factor.md#210-the-locator-file) | A new account on a Mac with a security chip is at tier T0. Section 1: T0 is built on macOS, not on Windows and Linux. Section 2.2: what the chip key protects, what an old copy still opens, and what was tested. Section 2.3: the two T0 bullets, the second one now built on macOS. Sections 2.6, 2.10, 2.13 and 3.1: the sentences that said the hardware factor was not built |
