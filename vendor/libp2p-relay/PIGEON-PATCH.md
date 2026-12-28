<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# Pigeon Swarm patch of `libp2p-relay` 0.22.0

`vendor/libp2p-relay` is the crates.io release `libp2p-relay` 0.22.0 with seven changes. The wire
format, the messages, the status codes and the protocol names are those of the release, so a patched
end and a released one work together. The root manifest and `fuzz/Cargo.toml` point
`[patch.crates-io]` at this folder. Of the programs only `pigeon-node` turns the feature `relay` of
`libp2p` on, so no client program contains this crate. The fuzz harness turns it on too, because it
builds what the product builds; no fuzz target drives this crate yet.

This crate asks, holds and counts. Who gets a place, how many places there are and every number come
from the program that runs it.

`SHA256SUMS` holds the sha256 of every other file of this folder, and `tools/guards/metadata_check.py`
holds the reviewed sha256 of `SHA256SUMS`; a changed file fails `just guards-scan`.

## Pristine source

- Pristine file: `libp2p-relay-0.22.0.crate` from crates.io, unpacked byte for byte before any change.
- Its sha256 is `e5227b053db429996242c00f6c756fd9b5382b942a03eec34b465431df29697a`, the checksum in
  the crates.io index.
- Licence: `MIT` (Parity Technologies, Protocol Labs), recorded for the whole folder in
  `REUSE.toml`. The release ships no licence file; its text is the header of each source file, and
  the patched files keep it.
- To read only the changed lines, unpack the `.crate` beside this folder and run
  `diff -ru libp2p-relay-0.22.0 vendor/libp2p-relay`. Each change carries a comment
  `pigeon: R-C|R-P|R-A|R-T|R-E|R-L|R-W, <reason>` at its main place. `PIGEON-PATCH.md`,
  `SHA256SUMS` and `src/behaviour/config.rs` are the added files; `src/behaviour/rate_limiter.rs` is the removed one.

## Every changed place

| Rule | File | Place |
| --- | --- | --- |
| R-C | `src/copy_future.rs` | the types `Side` and `Budget`, the arguments of `CopyFuture::new`, `forward_data` |
| R-C | `src/behaviour/handler.rs` | the first bytes of each end go into the copy, not before it; `Config::relayed_bytes` |
| R-C | `src/behaviour/config.rs` | `Limits`, `InvalidLimits` and the checks of `Config::new` |
| R-P | `src/behaviour.rs` | the events `ReservationReqReceived`, `ReservationReqAccepted` and `ReservationTimedOut` |
| R-P | `src/priv_client.rs` | the event `ReservationReqAccepted` |
| R-A | `src/behaviour/config.rs`, `src/lib.rs` | `Config`, `Admission` and `Permit`; the caps, the rate limiters and the default of `Config` are gone |
| R-A | `src/behaviour.rs` | `Reservation` holds the permit and its number, counted in `accepted_reservations`; `reservation_mut` and `end_reservation`; both requests ask `Admission` |
| R-A | `src/behaviour/handler.rs` | the reservation timer starts with the acceptance; the timer, the answer and the three events about them carry the number of the acceptance; a target with too many waiting requests refuses the next; the permit moves into the copy |
| R-A | `src/protocol/inbound_hop.rs` | `CircuitReq::permit` |
| R-T | `src/protocol.rs` | `time_until` and `before` |
| R-T | `src/protocol/inbound_hop.rs` | `CircuitReq::deadline`; `Limits` as one argument; `From<io::Error>` for `Error` |
| R-T | `src/behaviour/handler.rs` | the deadline on the stream to the target, its answer, both answers to the source, and the copy |
| R-E | `src/protocol/outbound_hop.rs` | `RESERVATION_SECS` and its check in `make_reservation` |
| R-L | `src/protocol/outbound_hop.rs` | the addresses of the answer are not read |
| R-L | `src/priv_client.rs`, `src/priv_client/handler.rs`, `src/priv_client/transport.rs` | the listener holds its one address; the handler no longer passes addresses or the local `PeerId` |
| R-W | `src/priv_client/transport.rs` | `Listener::close` closes its channel |
| R-W | `src/priv_client.rs` | `poll` skips a request that nobody waits for; a circuit without a connection to its relay fails |
| R-W | `src/priv_client/handler.rs` | `In::Reserve` for a listener that closed asks for nothing |

## Change R-C: an exact byte cap, and a counter

The release compares the sum with the cap after a pass that moves up to 8 KiB in each direction, does
not count the bytes that came with the handshake messages, and reads a cap of 0 as "no cap". Here the
cap covers every byte of both directions together. The copy writes at most what is left, and the
first byte beyond it ends the circuit without being written. A circuit that carries exactly its cap
ends without an error. `Config::new` refuses a cap of 0, and a duration above `u32::MAX` seconds,
which the release answers with a panic at the first circuit.

`relayed_bytes` is a counter that the program shares with the relay. It grows by each byte when it is
written to the other end, each byte once, and stops at `u64::MAX`.

## Change R-P: no panic that a peer or the order of events can cause

- On the relay, `ReservationReqAccepted` had `expect("valid connection")`. A peer that renews and
  reads the answer after its reservation ended reaches it, and the panic is in the task of the swarm,
  so the whole node stops.
- On the client, the event of the same name had `expect("Relay connection exist")`. A listener that
  closes while a renewal is on its way reaches it, with the same effect.
- `ReservationTimedOut` had an `unreachable!` for a connection that is gone.

Each such event is now dropped with a line at `debug`.

The panics that stay need a fault in this code or in the program that runs it, not a message:

- `behaviour.rs`: the two `assert!` about a relayed connection. Those get `dummy::ConnectionHandler`,
  which sends no event. Its two `debug_assert!` are in match arms that the empty list does not reach.
- `behaviour/handler.rs`: the five `expect` about a waiting request. A request is stored before its
  stream or future exists, under an id that is used once.
- `protocol/`: the `assert!` about an empty write buffer follow a finished flush. The `expect` of a
  `u32` duration is behind the check of `Config::new`. The `unwrap` of the system time needs a clock
  before 1970. The `unwrap` and the `expect` on the first message of an inbound stream follow a check
  that returned for a closed stream and for an error.
- `copy_future.rs`: a `usize` fits into a `u64`.
- `priv_client.rs`, `priv_client/handler.rs` and `priv_client/transport.rs`: the swarm closes only
  connections that it opened, the transport and the behaviour are dropped together, and a queue is
  popped after a check that it is not empty.

## Change R-A: the program decides who gets a place

The release has caps and rate limits of its own. Its cap per peer lets one reservation more through,
its cap of all reservations refuses renewals too, and its limits know nothing of the connections and
prefixes that the program counts. All of that is gone. `Admission` is asked for every reservation,
new or renewed, and for every circuit, with the peer, the connection and the remote address. A refusal
goes to the peer as `RESOURCE_LIMIT_EXCEEDED`, as before.

A yes is a `Permit`. It holds whatever the program put in and lives inside the reservation or the
circuit, so the place is free when that is dropped, on every path. No event has to arrive for it.

- Whether a request is a renewal comes from the table of the behaviour. The handler said so in the
  release, and it could say yes for a reservation that the behaviour had already ended.
- The life of a reservation starts when it is given. In the release it started when the peer had read
  the answer, so a peer that did not read held its place for longer than the answer told it.
- Each acceptance has a number, so the late end of an earlier reservation does not end the one that
  replaced it.
- One target answers ten requests at once. In the release the eleventh got no answer, and its entry
  stayed until the connection closed. It is refused now, with `RESOURCE_LIMIT_EXCEEDED`.

## Change R-T: one clock for a circuit

The release starts the clock of the circuit when the copy begins. Before that it waits up to 60
seconds for the answer of the target, and it writes its answer to the source and the first bytes
with no limit at all, so an end that does not read could hold a place until its connection closed.
Here the clock starts when the request for the circuit is read, and every later stage gets what is
left of it: the stream to the target, the answer of the target, both answers to the source, the
first bytes and the copy.

## Change R-E: the end of a reservation is checked before it is used

The answer of a relay names the time at which the reservation ends. The release makes a timer from it,
and a far time overflows and panics. An end that is not 2 to 120 minutes from now is an error of the
protocol (`InvalidReservationExpiration`), found before any timer. A relay should stay clear of both
ends of that range, because the clocks of two machines differ.

## Change R-L: the client listens on the address it asked for

The release makes a listen address of every address in the answer, so a relay could make a client
announce the addresses of others. Here the listener reports one address, the relay address given to
`listen_on` with the `PeerId` of the relay and of the client. The addresses in the answer are not read.

## Change R-W: a request that nobody waits for is dropped, and a circuit never dials its relay

`listen_on` and `dial` put a request into a queue that the behaviour reads later. In the release,
`remove_listener` leaves that request in the queue. When the connection to the relay is gone by then,
the behaviour dials the relay for it, or asks on another connection to the same relay. So a relay that
answers and closes at once could make this node dial it again and again at the speed of the relay, and
hold a reservation that no listener stands for.

- A listener that closes closes its channel, whichever way it closes. The behaviour skips a request
  for a closed listener before it dials or asks. When the listener closes while the relay is dialed
  for it, the new connection asks for nothing.
- The same holds for the dial of a circuit that was given up before the behaviour read its request.
- A circuit is opened only over a connection to the relay that is already there. Without one its dial
  fails. The release dials the relay itself. The program that runs this crate reserves streams on
  that connection before it dials a circuit, and on a connection made here it could reserve none.

`listen_on` for a relay without a connection still dials that relay, as in the release.

Two windows stay, both without a new dial. A stream that is already open to the relay is not closed
when its listener or dial is given up: it ends with the answer of the relay, after 60 seconds at the
latest. And a circuit is opened on the first connection to the relay at that moment, also when the
program had another one in mind that closed just before.

## Tests

`crates/node/tests/relay_patch.rs` drives every change with real connections over loopback. Where the
other end has to break the rules, the test speaks the protocol by hand.

| Rule | Test that fails without the change |
| --- | --- |
| R-C, the cap | `a_circuit_carries_exactly_its_cap_in_either_direction`, `a_circuit_stops_before_the_first_byte_above_its_cap`, `bytes_that_come_with_the_request_are_inside_the_cap`, `a_relay_without_a_byte_cap_or_with_an_endless_duration_is_refused` |
| R-C, the counter | `the_counter_has_every_byte_of_every_circuit_once`, `a_full_counter_stays_full` |
| R-P, the relay | `a_peer_that_reads_its_renewal_after_the_reservation_ended_does_not_stop_the_relay`, `a_renewal_that_crosses_the_end_of_the_reservation_does_not_stop_the_relay` |
| R-P, the client | `a_client_that_stopped_listening_during_a_renewal_goes_on` |
| R-A, the number of a reservation | `a_renewal_that_crosses_the_end_of_the_reservation_does_not_stop_the_relay`, `an_answer_that_fails_late_does_not_take_the_place_of_the_next_reservation`, `an_answer_that_is_read_late_reports_no_reservation_that_was_replaced` |
| R-A, the question | `the_node_is_asked_for_each_place_with_the_connection_and_the_address_it_came_from`, `a_full_relay_renews_a_reservation_and_refuses_a_new_one` |
| R-A, the place is free again | the tests named `…_gives_its_place_back…`, `a_peer_that_never_reads_the_answer_holds_a_place_for_the_life_of_a_reservation` |
| R-T | the tests named `…_holds_a_place_for_the_life_of_a_circuit`, `the_time_that_the_target_took_to_answer_is_part_of_the_life_of_a_circuit` |
| R-E | `a_relay_that_answers_an_endless_reservation_does_not_stop_its_client`, `a_client_takes_a_reservation_of_two_minutes_to_two_hours_and_no_other` |
| R-L | `a_client_listens_on_its_own_circuit_address_and_on_none_that_the_relay_names` |
| R-W, a listener | `a_listener_that_is_removed_before_the_relay_was_asked_asks_nobody_and_dials_nobody`, `a_listener_that_is_removed_while_its_relay_is_dialed_asks_nobody` |
| R-W, a circuit | `a_circuit_without_a_connection_to_its_relay_fails_and_dials_nobody`, `a_circuit_that_was_given_up_before_its_request_was_read_opens_no_stream` |
| the whole path | `two_clients_reach_each_other_through_the_relay` |

No test reaches two of the events that R-P drops, a request for a reservation and a timeout on a
connection that is gone: the swarm delivers no event of a closed connection.

The `cfg(test)` tests and `tests/` of the release are unchanged and do not run here: a patched
dependency is no workspace member. The ones in `src/copy_future.rs` also need `quickcheck`, which the
published manifest does not name, and they call the released form of `CopyFuture::new`.

## Upstream status and removal condition

Nothing has been sent upstream. Remove this folder, its row of `VENDORED_PACKAGES`, its rows of
`deny.toml` and `vendor/released.json`, both `[patch.crates-io]` entries and its entries of `REUSE.toml`,
`about.toml` and `.forgejo/gate-paths.txt` when a release meets all of these:

- the byte cap is exact, covers the first bytes, and the relayed bytes can be counted;
- the program decides on each reservation and circuit, and learns when each place is free;
- one time limit covers a circuit from its request to its end;
- no message of a peer or of a relay can cause a panic;
- a client announces no address that only the relay named;
- a request whose listener or dial is gone is dropped, and no circuit dials its relay;
- `crates/node/tests/relay_patch.rs` passes with nothing but renamed settings.
