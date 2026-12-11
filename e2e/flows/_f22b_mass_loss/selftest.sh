#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free dry cases of the assertion functions of flow F22b (assertions.sh):
# <FLOW>-ML<x>-dry-green runs a function on an input that must pass,
# <FLOW>-ML<x>-dry-red on one that must be refused; further -dry-red-<why> cases
# are the near misses (a loose substring, a missing field, an empty capture). It
# runs in every e2e host step through e2e/flows/_m2_common/selftest.sh (DR1).
#
#   e2e/flows/_f22b_mass_loss/selftest.sh     must exit 0
set -eu

HERE=$(cd "$(dirname "$0")" && pwd -P)
# shellcheck source=assertions.sh
. "$HERE/assertions.sh"

# shellcheck source=../_m2_common/helpers.sh
. "$HERE/../_m2_common/helpers.sh"

ID=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
OTHER=fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210
NEW=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
MID=00112233445566778899aabbccddeeff
MID2=ffeeddccbbaa99887766554433221100
H1=1111111111111111111111111111111111111111111111111111111111111111
H2=2222222222222222222222222222222222222222222222222222222222222222
A=/ip4/172.18.0.2/tcp/4002/p2p/12D3KooWAaa
B=/ip4/172.18.0.3/tcp/4002/p2p/12D3KooWBbb
C=/ip4/172.18.0.4/tcp/4002/p2p/12D3KooWCcc
SIZE=4096
GOT="got object=$ID bytes=$SIZE"
UNAV="error=ObjectUnavailable object=$ID holders_asked=2"
COPIES2="object=$ID copies=2
holder=$A
holder=$B"
STOPPED_AB="$A
$B"

# ML1: a live read, then every holder and no other node stopped, then the typed error inside the deadline.
m2_dry F22b-ML1-dry-green 0 f22b_ml1_ok "$GOT" "$COPIES2" "$STOPPED_AB" "$UNAV" 3 15 "$ID" "$SIZE"
m2_dry F22b-ML1-dry-green-at-the-deadline 0 f22b_ml1_ok "$GOT" "$COPIES2" "$B
$A" "$UNAV" 15 15 "$ID" "$SIZE"
m2_dry F22b-ML1-dry-green-zero-holders-asked 0 f22b_ml1_ok "$GOT" "$COPIES2" "$STOPPED_AB" "error=ObjectUnavailable object=$ID holders_asked=0" 0 15 "$ID" "$SIZE"
m2_dry F22b-ML1-dry-red 1 f22b_ml1_ok "$GOT" "$COPIES2" "$STOPPED_AB" "$GOT" 3 15 "$ID" "$SIZE"
m2_dry F22b-ML1-dry-red-control-read-failed 1 f22b_ml1_ok "$UNAV" "$COPIES2" "$STOPPED_AB" "$UNAV" 3 15 "$ID" "$SIZE"
m2_dry F22b-ML1-dry-red-control-empty 1 f22b_ml1_ok "" "$COPIES2" "$STOPPED_AB" "$UNAV" 3 15 "$ID" "$SIZE"
m2_dry F22b-ML1-dry-red-control-wrong-size 1 f22b_ml1_ok "got object=$ID bytes=1" "$COPIES2" "$STOPPED_AB" "$UNAV" 3 15 "$ID" "$SIZE"
m2_dry F22b-ML1-dry-red-one-holder-left-running 1 f22b_ml1_ok "$GOT" "$COPIES2" "$A" "$UNAV" 3 15 "$ID" "$SIZE"
m2_dry F22b-ML1-dry-red-another-node-stopped 1 f22b_ml1_ok "$GOT" "$COPIES2" "$STOPPED_AB
$C" "$UNAV" 3 15 "$ID" "$SIZE"
m2_dry F22b-ML1-dry-red-nothing-stopped 1 f22b_ml1_ok "$GOT" "$COPIES2" "" "$UNAV" 3 15 "$ID" "$SIZE"
m2_dry F22b-ML1-dry-red-stopped-twice 1 f22b_ml1_ok "$GOT" "$COPIES2" "$A
$A" "$UNAV" 3 15 "$ID" "$SIZE"
m2_dry F22b-ML1-dry-red-holder-list-shorter-than-count 1 f22b_ml1_ok "$GOT" "object=$ID copies=3
holder=$A
holder=$B" "$STOPPED_AB" "$UNAV" 3 15 "$ID" "$SIZE"
m2_dry F22b-ML1-dry-red-count-without-holders 1 f22b_ml1_ok "$GOT" "object=$ID copies=2" "$STOPPED_AB" "$UNAV" 3 15 "$ID" "$SIZE"
m2_dry F22b-ML1-dry-red-late 1 f22b_ml1_ok "$GOT" "$COPIES2" "$STOPPED_AB" "$UNAV" 16 15 "$ID" "$SIZE"
m2_dry F22b-ML1-dry-red-hang-no-answer 1 f22b_ml1_ok "$GOT" "$COPIES2" "$STOPPED_AB" "" 3 15 "$ID" "$SIZE"
m2_dry F22b-ML1-dry-red-generic-error 1 f22b_ml1_ok "$GOT" "$COPIES2" "$STOPPED_AB" "error=Timeout" 3 15 "$ID" "$SIZE"
m2_dry F22b-ML1-dry-red-lost-answer 1 f22b_ml1_ok "$GOT" "$COPIES2" "$STOPPED_AB" "error=ObjectLost object=$ID holders_asked=2" 3 15 "$ID" "$SIZE"
m2_dry F22b-ML1-dry-red-other-object 1 f22b_ml1_ok "$GOT" "$COPIES2" "$STOPPED_AB" "error=ObjectUnavailable object=$OTHER holders_asked=2" 3 15 "$ID" "$SIZE"
m2_dry F22b-ML1-dry-red-no-elapsed-time 1 f22b_ml1_ok "$GOT" "$COPIES2" "$STOPPED_AB" "$UNAV" "" 15 "$ID" "$SIZE"
m2_dry F22b-ML1-dry-red-no-deadline 1 f22b_ml1_ok "$GOT" "$COPIES2" "$STOPPED_AB" "$UNAV" 3 "" "$ID" "$SIZE"
m2_dry F22b-ML1-dry-red-copies-of-another-object 1 f22b_ml1_ok "$GOT" "$COPIES2" "$STOPPED_AB" "$UNAV" 3 15 "$OTHER" "$SIZE"

# ML3: every live node answers with the typed error, never lost, deleted or not found.
LIVE="pub1
both"
N1="node=pub1 $UNAV"
N2="node=both $UNAV"
m2_dry F22b-ML3-dry-green 0 f22b_ml3_ok "$N1
$N2" "$LIVE" "$ID"
m2_dry F22b-ML3-dry-green-any-order 0 f22b_ml3_ok "$N2
$N1" "$LIVE" "$ID"
m2_dry F22b-ML3-dry-red 1 f22b_ml3_ok "$N1
node=both error=ObjectDeleted object=$ID holders_asked=2" "$LIVE" "$ID"
m2_dry F22b-ML3-dry-red-lost 1 f22b_ml3_ok "$N1
node=both error=ObjectLost object=$ID holders_asked=2" "$LIVE" "$ID"
m2_dry F22b-ML3-dry-red-not-found 1 f22b_ml3_ok "$N1
node=both error=NotFound object=$ID holders_asked=2" "$LIVE" "$ID"
m2_dry F22b-ML3-dry-red-a-node-has-a-copy 1 f22b_ml3_ok "$N1
node=both $GOT" "$LIVE" "$ID"
m2_dry F22b-ML3-dry-red-a-node-did-not-answer 1 f22b_ml3_ok "$N1" "$LIVE" "$ID"
m2_dry F22b-ML3-dry-red-extra-node 1 f22b_ml3_ok "$N1
$N2
node=pub3 $UNAV" "$LIVE" "$ID"
m2_dry F22b-ML3-dry-red-node-twice 1 f22b_ml3_ok "$N1
$N1" "$LIVE" "$ID"
m2_dry F22b-ML3-dry-red-node-twice-and-one-missing 1 f22b_ml3_ok "$N1
$N1
$N2" "$LIVE" "$ID"
m2_dry F22b-ML3-dry-red-other-object 1 f22b_ml3_ok "$N1
node=both error=ObjectUnavailable object=$OTHER holders_asked=2" "$LIVE" "$ID"
m2_dry F22b-ML3-dry-red-extra-field 1 f22b_ml3_ok "$N1
$N2 hint=restore" "$LIVE" "$ID"
m2_dry F22b-ML3-dry-red-no-node-name 1 f22b_ml3_ok "$N1
node= $UNAV" "$LIVE" "$ID"
m2_dry F22b-ML3-dry-red-holders-asked-malformed 1 f22b_ml3_ok "$N1
node=both error=ObjectUnavailable object=$ID holders_asked=02" "$LIVE" "$ID"
m2_dry F22b-ML3-dry-red-empty 1 f22b_ml3_ok "" "$LIVE" "$ID"
m2_dry F22b-ML3-dry-red-no-live-nodes 1 f22b_ml3_ok "$N1" "" "$ID"
m2_dry F22b-ML3-dry-red-no-object 1 f22b_ml3_ok "$N1
$N2" "$LIVE" ""

# ML2a: the one re-seal: same message id, another blob digest read from the nodes, shown once, acknowledged.
OBJ2=3333333333333333333333333333333333333333333333333333333333333333
BEFORE="message=$MID state=AwaitingAcknowledgement object=$H1"
AFTER="message=$MID state=Acknowledged object=$H2"
SHOWN="received message=$MID"
CP1="object=$H1 copies=2
holder=$A
holder=$B
blob_sha256=$H1"
CP2="object=$H2 copies=1
holder=$C
blob_sha256=$H2"
m2_dry F22b-ML2a-dry-green 0 f22b_ml2a_ok "$BEFORE" "$AFTER" "$MID" "$SHOWN" "$CP1" "$CP2"
m2_dry F22b-ML2a-dry-green-same-object-key 0 f22b_ml2a_ok "$BEFORE" "message=$MID state=Acknowledged object=$H1" "$MID" "$SHOWN" "$CP1" "object=$H1 copies=1
holder=$C
blob_sha256=$H2"
m2_dry F22b-ML2a-dry-red-same-bytes-resent 1 f22b_ml2a_ok "$BEFORE" "$AFTER" "$MID" "$SHOWN" "$CP1" "object=$H2 copies=1
holder=$C
blob_sha256=$H1"
m2_dry F22b-ML2a-dry-red-outbox-line-with-a-digest 1 f22b_ml2a_ok "$BEFORE blob_sha256=$H1" "$AFTER blob_sha256=$H2" "$MID" "$SHOWN" "$CP1" "$CP2"
m2_dry F22b-ML2a-dry-red-no-digest-from-the-node-before 1 f22b_ml2a_ok "$BEFORE" "$AFTER" "$MID" "$SHOWN" "object=$H1 copies=2
holder=$A
holder=$B" "$CP2"
m2_dry F22b-ML2a-dry-red-no-digest-from-the-node-after 1 f22b_ml2a_ok "$BEFORE" "$AFTER" "$MID" "$SHOWN" "$CP1" "object=$H2 copies=1
holder=$C"
m2_dry F22b-ML2a-dry-red-digest-twice 1 f22b_ml2a_ok "$BEFORE" "$AFTER" "$MID" "$SHOWN" "$CP1" "$CP2
blob_sha256=$OBJ2"
m2_dry F22b-ML2a-dry-red-no-copy-after-the-re-seal 1 f22b_ml2a_ok "$BEFORE" "$AFTER" "$MID" "$SHOWN" "$CP1" "object=$H2 copies=0
blob_sha256=$H2"
m2_dry F22b-ML2a-dry-red-copies-answer-of-another-object 1 f22b_ml2a_ok "$BEFORE" "$AFTER" "$MID" "$SHOWN" "$CP1" "object=$OBJ2 copies=1
holder=$C
blob_sha256=$H2"
m2_dry F22b-ML2a-dry-red-digest-uppercase 1 f22b_ml2a_ok "$BEFORE" "$AFTER" "$MID" "$SHOWN" "$CP1" "object=$H2 copies=1
holder=$C
blob_sha256=2222222222222222222222222222222222222222222222222222222222222222A"
m2_dry F22b-ML2a-dry-red-digest-short 1 f22b_ml2a_ok "$BEFORE" "$AFTER" "$MID" "$SHOWN" "$CP1" "object=$H2 copies=1
holder=$C
blob_sha256=22"
m2_dry F22b-ML2a-dry-red-still-awaiting 1 f22b_ml2a_ok "$BEFORE" "message=$MID state=AwaitingAcknowledgement object=$H2" "$MID" "$SHOWN" "$CP1" "$CP2"
m2_dry F22b-ML2a-dry-red-failed 1 f22b_ml2a_ok "$BEFORE" "message=$MID state=Failed object=$H2" "$MID" "$SHOWN" "$CP1" "$CP2"
m2_dry F22b-ML2a-dry-red-never-awaited 1 f22b_ml2a_ok "message=$MID state=Acknowledged object=$H1" "$AFTER" "$MID" "$SHOWN" "$CP1" "$CP2"
m2_dry F22b-ML2a-dry-red-new-message-id 1 f22b_ml2a_ok "$BEFORE" "message=$MID2 state=Acknowledged object=$H2" "$MID" "$SHOWN" "$CP1" "$CP2"
m2_dry F22b-ML2a-dry-red-two-records-after 1 f22b_ml2a_ok "$BEFORE" "$AFTER
message=$MID2 state=Acknowledged object=$H2" "$MID" "$SHOWN" "$CP1" "$CP2"
m2_dry F22b-ML2a-dry-red-two-records-before 1 f22b_ml2a_ok "$BEFORE
$BEFORE" "$AFTER" "$MID" "$SHOWN" "$CP1" "$CP2"
m2_dry F22b-ML2a-dry-red-shown-twice 1 f22b_ml2a_ok "$BEFORE" "$AFTER" "$MID" "$SHOWN
$SHOWN" "$CP1" "$CP2"
m2_dry F22b-ML2a-dry-red-never-shown 1 f22b_ml2a_ok "$BEFORE" "$AFTER" "$MID" "" "$CP1" "$CP2"
m2_dry F22b-ML2a-dry-red-shown-another-message 1 f22b_ml2a_ok "$BEFORE" "$AFTER" "$MID" "received message=$MID2" "$CP1" "$CP2"
m2_dry F22b-ML2a-dry-red-shown-and-a-second-one 1 f22b_ml2a_ok "$BEFORE" "$AFTER" "$MID" "$SHOWN
received message=$MID2" "$CP1" "$CP2"
m2_dry F22b-ML2a-dry-red-record-without-object 1 f22b_ml2a_ok "$BEFORE" "message=$MID state=Acknowledged" "$MID" "$SHOWN" "$CP1" "$CP2"
m2_dry F22b-ML2a-dry-red-empty-after 1 f22b_ml2a_ok "$BEFORE" "" "$MID" "$SHOWN" "$CP1" "$CP2"
m2_dry F22b-ML2a-dry-red-empty-before 1 f22b_ml2a_ok "" "$AFTER" "$MID" "$SHOWN" "$CP1" "$CP2"
m2_dry F22b-ML2a-dry-red-no-message-id 1 f22b_ml2a_ok "$BEFORE" "$AFTER" "" "$SHOWN" "$CP1" "$CP2"
m2_dry F22b-ML2a-dry-red-short-message-id 1 f22b_ml2a_ok "message=0011 state=AwaitingAcknowledgement object=$H1" "message=0011 state=Acknowledged object=$H2" "0011" "received message=0011" "$CP1" "$CP2"

# ML2b: the republish restores the object under a new object id; the old id stays unavailable.
REPUB="republished old=$ID new=$NEW"
GOT_NEW="got object=$NEW bytes=$SIZE"
m2_dry F22b-ML2b-dry-green 0 f22b_ml2b_ok "$REPUB" "$ID" "$UNAV" "$GOT_NEW" "$SIZE"
m2_dry F22b-ML2b-dry-red 1 f22b_ml2b_ok "$REPUB" "$ID" "$GOT" "$GOT_NEW" "$SIZE"
m2_dry F22b-ML2b-dry-red-same-object-id 1 f22b_ml2b_ok "republished old=$ID new=$ID" "$ID" "$UNAV" "$GOT" "$SIZE"
m2_dry F22b-ML2b-dry-red-new-id-not-readable 1 f22b_ml2b_ok "$REPUB" "$ID" "$UNAV" "error=ObjectUnavailable object=$NEW holders_asked=2" "$SIZE"
m2_dry F22b-ML2b-dry-red-new-id-wrong-size 1 f22b_ml2b_ok "$REPUB" "$ID" "$UNAV" "got object=$NEW bytes=1" "$SIZE"
m2_dry F22b-ML2b-dry-red-read-of-another-new-id 1 f22b_ml2b_ok "$REPUB" "$ID" "$UNAV" "got object=$OTHER bytes=$SIZE" "$SIZE"
m2_dry F22b-ML2b-dry-red-old-id-readable-again 1 f22b_ml2b_ok "$REPUB" "$ID" "$GOT" "$GOT_NEW" "$SIZE"
m2_dry F22b-ML2b-dry-red-old-id-answer-is-another-object 1 f22b_ml2b_ok "$REPUB" "$ID" "error=ObjectUnavailable object=$OTHER holders_asked=2" "$GOT_NEW" "$SIZE"
m2_dry F22b-ML2b-dry-red-republish-names-another-old-id 1 f22b_ml2b_ok "republished old=$OTHER new=$NEW" "$ID" "$UNAV" "$GOT_NEW" "$SIZE"
m2_dry F22b-ML2b-dry-red-republish-failed 1 f22b_ml2b_ok "" "$ID" "$UNAV" "$GOT_NEW" "$SIZE"
m2_dry F22b-ML2b-dry-red-republish-two-lines 1 f22b_ml2b_ok "$REPUB
$REPUB" "$ID" "$UNAV" "$GOT_NEW" "$SIZE"
m2_dry F22b-ML2b-dry-red-new-id-malformed 1 f22b_ml2b_ok "republished old=$ID new=abc" "$ID" "$UNAV" "got object=abc bytes=$SIZE" "$SIZE"
m2_dry F22b-ML2b-dry-red-no-old-id 1 f22b_ml2b_ok "$REPUB" "" "$UNAV" "$GOT_NEW" "$SIZE"

m2_dry_end
