# TCP lifecycle CPN model

Open `tcp_lifecycle_measurement.PNPRO` in GreatSPN, or use `pnpro_paths.py` in
the parent folder. The model has 60 places and 214 transitions. It is a finite
symbolic Linux TCP abstraction with attacker sends, server state processing,
closing, waits and sequential reconnection. It is not a full Linux kernel model.

## Color classes

| Class | Colors | Meaning |
| --- | --- | --- |
| `FOUR_TUPLE` | `tuple_a`, `tuple_b` | Equality classes of the complete ordered client/server IP-and-port tuple |
| `L_ISN` | `red`, `blue` | Attacker initial sequence-number classes |
| `R_ISN` | `pink`, `purple` | Server initial sequence-number classes |
| `TTL_SCOPE` | `TTL_REACHES_SERVER`, `TTL_NIDS_ONLY` | Server-reaching or NIDS-visible-only delivery |
| `CHECKSUM_STATUS` | `CHECKSUM_VALID`, `CHECKSUM_INVALID` | Symbolic checksum validity |

The same attacker send transitions bind both TTL and checksum choices. These
are actual PNPRO colors/tokens. The path finder parameter
`COLOR_VARIANT_CLASSES` decides which identities may be grouped as variants;
by default TTL and checksum remain part of the path identity. Four-tuple colors represent whole-tuple equality, not independently
enumerated addresses/ports. Sequence and ACK fields also use symbolic profiles.

## Delivery and checksum

| TTL | Checksum | Behavior |
| --- | --- | --- |
| Server-reaching | Valid | Normal modeled server processing |
| Server-reaching | Invalid | Server discards the packet, without an accepted TCP effect or reply |
| NIDS-only | Either | Packet expires before Linux receives it |

`NETWORK_NIDS_FORWARD_TO_SERVER`, `NETWORK_NIDS_ONLY_EXPIRE`, and
`R_DROP_INVALID_CHECKSUM_SERVER` implement these actions inside the PNPRO.
NIDS-only expiry and invalid-checksum discard restore the complete pre-send
physical marking. The external cost monitor still records that transmission.
Its revised W rule remembers only the previous attacker packet, so a repeated
discarded/expired packet is still recognized even though the marking was restored.
Forwarding, expiry and discard are internal zero-cost actions; a packet is
charged once at its send. Server replies carry valid checksum status.

NIDS is an observation point between attacker and server. No particular NIDS
product's state machine, checksum policy or filtering behavior is predicted.
TTL classes are delivery abstractions, not numeric TTL calibration. Essential
handshake packets must reach the server validly to establish the connection;
colorings that prevent a required checkpoint are not successful variants.

## Incarnations and knowledge

`INITIAL_CONNECTION_ATTACKER` chooses the first tuple and both ISNs.
After the current child reaches a drained `TCP_CLOSE_SERVER`, explicit cleanup
and `SELECT_CONNECTION_ATTACKER` choose the next combination. The listener
persists; the old child does not turn into the listener. TIME_WAIT must finish
through its modeled wait/exit before this selection can occur.

The query captures `CONNECTION_TUPLE_CONTEXT`, `A_IRS_ATTACKER`, and
`R_ISS_SERVER` at establishment checkpoints to annotate same/different reuse.
Previously observed server ISN colors remain remembered. Receiving a server
packet is required to learn a previously unknown color; selecting a new
connection does not reveal its hidden server ISN.

The default closing checkpoint accepts TIME_WAIT or CLOSE. FIN_WAIT1/2,
CLOSE_WAIT, CLOSING and LAST_ACK indicate incomplete shutdown and are not used
as confirmation of closure. Earlier states can be queried explicitly by
changing `CLOSING_STATES`; doing so does not skip the remaining modeled teardown.

## Stability and abstraction

Stable ESTABLISHED requires completed handshake processing, an available
attacker and drained packet channels, with no enabled mandatory internal
processing. This excludes a transient ESTABLISHED marking immediately followed
by mandatory teardown. Optional packet sends, waits and explicit reconnection
choices do not themselves make a marking unstable.

`WAIT_R_*` and `PACKET_SEND_WAIT_R_*` are explicitly classified waits. Their
configured duration of one is an abstract placeholder, not a PNPRO rate or a
measured Linux timer. Timer choices are not driven by a numeric clock model;
weights can therefore materially change the ranking of timeout completions.
Both defer-accept settings start at zero; change both
`TCP_DEFER_ACCEPT_SERVER` and `DEFER_CONFIG_SERVER` to study that policy.

Only one live connection context is represented, with at most one packet per
direction. Concurrent old/new connections, arbitrary old-incarnation packet
forging, numeric 32-bit serial arithmetic, numeric checksum/offload computation,
IP routing, packet loss, PAWS, IPsec/xfrm, full receive queues, application
data/accept scheduling and numeric TCP timers are outside this abstraction.
The ordinary-history and cost policy is in `HISTORY_COSTS` in the script;
no external model profile or generator is needed to run the supplied PNPRO.
