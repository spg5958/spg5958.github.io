# Generic staged Dijkstra — complete paths through stable ordered goals

This offline simulator reads the actual PNPRO markings, guards, priorities,
colored bindings and firings. Python 3.11+ and its standard library are enough.
The supplied symbolic TCP lifecycle model is unchanged by this update.

## Run on the 64 GB server

```bash
cd pnpro_generic_paths_extended
python3 pnpro_paths.py
```

Open `results/index.html` while it runs. Edit parameters at the top of the
script; no command-line arguments or configuration file are required.

```python
K = 1000
SEARCH_MODE = 'staged'     # Per-stage quotas; save only COMPLETE paths through ALL goals.
PATHS_PER_STAGE = [100, 100, K]  # Goal 1, goal 2, final goal.
PIPELINE_STAGES = True
GRAPH_STORAGE = 'auto'
FRONTIER_STORAGE = 'auto'
RAM_BUDGET_GB = 40.0
FRONTIER_MEMORY_PAIRS = 0
LIVE_EXPORT = True
REUSE_EXPORT_GRAPH = True
```

The results index uses a two-pane browser. A searchable path list with a cost
filter sits on the left; the selected packet-exchange report opens on the
right. The list and report scroll independently, and choosing another path
keeps the list's scroll position. The header's **Back** button and browser
Back/Forward restore earlier selections. **Open report in new tab** opens a
standalone report with its own navigation.

Only the selected report is loaded into the right pane. Its representative,
all colored variants, filters, bold ISN labels and clickable packet details
remain available. The index keeps its left list and larger right detail pane
side by side at narrower widths too.
During a live run, **Refresh results** reloads the saved index while retaining
the selected path in the URL. Optional checkpoint indexes use the same layout
and provide a Back link to the complete-result index.

`auto` starts the graph registry and Dijkstra queues in RAM. The 40 GiB setting
is a **soft spill trigger**, not preallocated memory or a strict process limit.
It leaves headroom on a 64 GB machine for the OS and full colored export. Under
pressure, derived caches are cleared and exact search records move to temporary
SQLite tables, preserving IDs, queued prefixes and dominance information.
No paths are discarded because of RAM usage. `FRONTIER_MEMORY_PAIRS=0` uses RAM
pressure alone; a positive value adds an optional record-count spill trigger.
Use a smaller RAM budget on a machine with less memory.

The current word's working set and an individual page's full execution graph
still use RAM, so an arbitrary PNPRO cannot have a guaranteed hard RAM limit.
Disk spill trades speed for retained search capacity. Temporary databases live
in `results/_search_work/` and are removed on clean exit. After an OS kill,
remove stale work files only when no process is using that results directory.
The databases are scratch work, not search-resume checkpoints.

## Select which classes form color variants

At the top of `pnpro_paths.py`:

```python
PATH_IDENTITY = "classes"
COLOR_VARIANT_CLASSES = ("L_ISN", "R_ISN")
```

The default groups consistent attacker/server ISN renamings. Every binding
outside the selected classes stays in the ranked path identity: SEQ/window,
ACK, flags, payload profile, four-tuple, TTL and checksum choices therefore
remain separate paths when their values differ. This grouping is applied
during Dijkstra ranking, before accepting endpoint paths or applying a
stage quota; it is not a post-selection merge of transition-only paths.

Examples:

```python
COLOR_VARIANT_CLASSES = ()  # Every bound visible word is a separate path.
COLOR_VARIANT_CLASSES = ("L_ISN",)  # Only attacker ISN renamings may group.
COLOR_VARIANT_CLASSES = ("L_ISN", "R_ISN", "FOUR_TUPLE")
```

Use exact class names from the PNPRO. Scalar and product class names are
accepted; a product selects all its scalar component domains. For example,
`("PAIR",)` selects `L_ISN` and `R_ISN` in this model. Unknown or duplicate
names raise a clear error. `INSPECT_ONLY=True` lists class names and the active
selection. For another net without ISNs, set the selection to its own classes
or `()`.

Renaming is consistent across the entire path, including stage boundaries and
reconnection. Thus red→red and blue→blue can be variants; red→red and red→blue
are different paths. Reusing a selected identity and choosing a different one
stay distinct. The mapping is retained even if the CPN later forgets the old
color and returns to the same physical marking. Existing selected colors in
the starting marking are anchors. Selecting a class is a grouping policy;
it does not change concrete guards, enablement, W packet identity or costs,
and it never manufactures unreachable color combinations.

Ranked word keys use aliases such as `L_ISN:1`. These are search labels only;
CPN tokens, packet bindings, markings and exported traces keep their actual
colors. Full colored histories and their cost ranges are retained.

`run_manifest.json` records the query and class selection for audit. Every
normal invocation starts a fresh search from the PNPRO; there is no
export-only mode. Use a new RESULTS folder to retain an earlier run.

## Existing search and storage optimizations

- The hot registry and both kinds of Dijkstra queue start in RAM, avoiding a
  SQLite query and JSON/decompression work for almost every state lookup.
- The default `staged` mode merges goal-to-goal Dijkstra queues by least pending
  **actual cumulative cost**. Each checkpoint has its own shared prefix quota.
  Eligible colors of an accepted prefix continue into the next stage at their
  actual costs, preserving the full prefix history. Only paths through all
  ordered goals are accepted as final results. Search uses one process,
  without parallel workers.
- Optional `global` mode uses one complete-query Dijkstra search without
  intermediate quotas. Optional `all_goals` mode ranks intermediate and final
  endpoint prefixes together; it is a different output scope.
- Stage handoffs stream newly reached endpoints directly. They no longer
  replay every retained prefix's entire colored execution graph during search.
- Required input places index transition candidates. Full token matching,
  guards, inhibitors and global immediate priorities still decide firings.
- Zero-cost internal firings are followed to goal/decision boundaries during
  ranking. Every internal trace is restored for HTML. Choices that coexist
  with internal processing are preserved.
- Incarnation captures and display counters are reconstructed on export when
  they do not affect future costs. Search keys retain complete markings,
  goal progress, ordinary-reference state, W memory and required resource data.
- Exact colored successor templates are shared across previous-packet memories
  and actual edge-cost buckets, including work after a stage quota fills.
- Ranking merges dominated histories of the **same visible prefix**: for an
  otherwise identical state, the two cheapest distinct last-packet memories
  suffice. Its next attacker packet can equal at most one of them; after that
  send, previous memory is overwritten. Any third, no-cheaper memory cannot
  improve the minimum cost of any suffix. This is a ranking equivalence proof,
  not a cap on reported color variants.
- Exact top-K prefix dominance and the bounded-W cost proof also reject later
  redundant work. Shared full-export graphs reuse colored prefixes between
  result pages instead of rebuilding them for every result. The replay cache
  has separate RAM settings, EXPORT_CACHE_ENTRIES and EXPORT_CACHE_ROWS, so
  a long colored prefix can stay cached across pages.

All queues remain Dijkstra queues: g for reached states, g+c for a task that
will generate edges whose **actual** cost is c. There is no A* priority,
projection helper, guessed remaining cost or default cost ceiling. These
optimizations do not remove the general state-explosion problem or the work
needed to represent a large output.

In final-only `SEARCH_MODE='staged'`, `PIPELINE_STAGES=False` restores
sequential stage searches. `all_goals` always uses merged stage queues and
ignores that switch. `CONTRACT_ZERO_COST=False`, `INDEX_INPUT_GATES=False`,
`SAFE_K_DOMINANCE=False`, `LAZY_COST_EXPANSION=False` and
`REUSE_EXPORT_GRAPH=False` disable their respective optimizations. Custom cost
callbacks and older decision-history policies use conservative fallback paths
for optimizations whose proofs require the built-in previous-packet W rule.

## Ordered goals, K and result order

The default `SEARCH_MODE='staged'` uses **a quota at every goal and saves only
complete paths that pass through every goal in order**. With the supplied TCP
model, every saved result follows:

**Initial marking → stable ESTABLISHED → stable TIME_WAIT/CLOSE → stable
ESTABLISHED again.**

The delivered settings are `K=1000` and `PATHS_PER_STAGE=[100, 100, K]`:

| Stage | Prefix endpoint | Quota |
| --- | --- | --- |
| 1 | Initial marking → first stable ESTABLISHED | 100 prefixes |
| 2 | Initial marking → goal 1 → stable TIME_WAIT/CLOSE | 100 prefixes total across all incoming stage-1 prefixes |
| 3 | Initial marking → goal 1 → goal 2 → stable ESTABLISHED again | Up to 1,000 complete paths |

Each quota is shared across the stage; it is not a separate quota for every
parent path, and it does not count ISN color variants as separate paths.
Intermediate prefixes are used to seed the next stage and do not consume the
final-result count. Only the last stage contributes to the root results and
the two root probe JSON files.

Quotas are maximum counts. With `PIPELINE_STAGES=True`, a later stage may run
before an earlier stage fills its quota; the scheduler stops when the final
target is reached. Set it to `False` to finish each intermediate stage before
starting the next stage. Both settings preserve full prefixes and cumulative
costs at handoff.

`PATHS_PER_STAGE` accepts a list or tuple with one positive integer per entry
in `GOAL_SEQUENCE`. A single positive integer retains the older behavior of
applying the same quota at every goal. For example, `PATHS_PER_STAGE=100`
would also cap the final output at 100. The final requested count is
`min(K, last_stage_quota)`. The search can return fewer paths if retained
prefixes have too few successful continuations or a resource limit is reached.

**Intermediate caps can exclude a globally shorter complete path.** Dijkstra
ranks retained prefixes and their continuations by cumulative cost, but capped
mode does not claim global top-K coverage of the uncapped CPN. The report sets
`global_shortest_guarantee=False`, records configured `stage_quotas` and
`effective_stage_quotas`, and records the actual retained counts per stage.
Use `SEARCH_MODE='global'` for an uncapped complete-query search.

Every result includes its entire history from the initial marking. Search
preserves the complete physical marking, prior goal progress, color-renaming
history, previous-packet memory and cumulative cost across goal boundaries.
It does not start a new independent connection or reset cost at a checkpoint.
Results are ranked by cumulative configured cost, not solely packet count.

### What stable means

All three supplied goals have `stable=True`. A checkpoint counts only after
its marking predicates hold, pending packet channels and mandatory response
construction places are empty, and uncharged internal processing has finished.
For example, a packet that briefly enters ESTABLISHED and then processes an
in-order FIN into CLOSE_WAIT does not satisfy an ESTABLISHED checkpoint.

A stable state can remain until a **new packet, an explicit application close,
or a modeled timeout** occurs. Those later actions can legitimately change the
TCP state. Stability does not require immunity to them, and does not promise a
minimum duration in seconds. The PNPRO uses untimed firings and abstract wait
units; no synthetic dwell step or artificial timing constraint is added.
The closing checkpoint accepts TIME_WAIT or CLOSE, and this model reaches
CLOSE before choosing a new connection context. `NEW_CONNECTION_ATTACKER` is
an explicit next experiment action and is exempt from the closure checkpoint's
internal-processing check.

### Other search modes

| `SEARCH_MODE` | Returned paths | Role of `PATHS_PER_STAGE` |
| --- | --- | --- |
| `'staged'` (default) | Complete paths that reach every goal in order | One quota per goal; final count is at most `min(K, last_stage_quota)` |
| `'global'` | K complete paths that reach every goal in order | Ignored; no intermediate quota |
| `'all_goals'` | K total paths across intermediate and final ordered goal endpoints | Ignored |

In `staged`, the cap is shared across all incoming prefixes, not a separate
quota for each parent. It can discard a prefix needed by a globally shorter
final path, so that mode does not claim global top-K coverage.

The optional `all_goals` mode mixes initial→G1, initial→G1→G2 and
initial→G1→G2→G3 prefixes in one cost ranking. Its result identity is
(endpoint checkpoint, visible word). There is no reserved quota per goal;
all K outputs may stop at G1. Its internal cap of K per stage cannot prune a
candidate before K endpoint results have been accepted in total. This is
available for inspecting prefixes and is not the default complete-path query.

`EXPORT_STAGE_PAGES=False` leaves intermediate prefix pages disabled. The
root result pages and probe files contain complete paths through all stable
goals regardless of whether optional intermediate pages are enabled.

## Every complete path is exported before the next result

When a word completes all ordered goals, the default mode saves it and its
frozen query, then finishes that path's packet diagram, markings, header fields,
incarnation annotations, filters, **every successful color variant**, and both
packet JSON exports before continuing to the next result. There is no color
quota. The optional `all_goals` mode exports each accepted endpoint prefix
against its own ordered-goal prefix and labels the reached checkpoint.

While colors are being generated, the index clearly labels the saved preview
as pending. The full HTML replaces it atomically and is marked complete only
after it has been written. Completed pages remain usable if a process or tmux
session stops. Shared export caching changes neither page independence nor
color coverage; the cache can spill to disk too.

Only these output files are needed:

```text
results/
  index.html
  run_manifest.json
  run.log
  tcp_probes.jsonl
  tcp_probes_color_variants.jsonl
  paths/
    path_000001.html
    path_000002.html
    ...
```

Each result HTML embeds its graph, markings and color index. Download links
create data from that embedded payload; duplicate graph JSON/CSV sidecars are not
written by default. Packet-sequence JSONL exports are enabled separately.
Every TCP packet card now includes bold, colored labels such as
`Attacker ISN = "red"` and `Server ISN = "pink"`. Red, blue, pink and purple
identities use matching readable text hues. Labels come from the concrete
edge markings of that variant and change with its connection context. They
identify symbolic ISNs; they do not imply that the attacker already knows the
server ISN. Missing identities are not guessed, and compatible alternative
attacker/server pairs remain paired. Representative diagrams use the same labels.

To change **only an existing index layout**, set `RESULTS` to the output folder
and run this from the updated script's folder:

```bash
python3 -c 'import pnpro_paths as p; p.refresh_index_page()'
```

This rewrites only `RESULTS/index.html`: all probes are listed on the left,
the first probe opens automatically on the right, and selecting another probe
loads its details in that same larger right pane. It prints the absolute path
of the updated index so you can open that file. Probe detail pages, packet JSON,
the manifest and search results are untouched.

The exporter now uses this split index during export as well as after export,
including interrupted runs. There is no plain-list fallback.

To update the layout and labels of **all existing HTML reports without rerunning the search**,
replace `pnpro_paths.py` with this version, keep its `RESULTS` setting pointed
at those reports, and run this from the script's folder:

```bash
python3 -c 'import pnpro_paths as p; p.refresh_diagram_pages()'
```

This refreshes completed HTML pages from their embedded saved data and rebuilds
the root/checkpoint indexes from `run_manifest.json` when available. Older
per-path exports can rebuild their root index from `search_summary.json` and
`execution_graphs.jsonl`. Unfinished previews and pages without saved diagram
data are skipped. Rankings, graph data, the manifest and both packet JSON
files stay unchanged. Running `python3 pnpro_paths.py` normally still starts
a fresh search.

The default root index contains complete paths through all goals. In staged
mode, `EXPORT_STAGE_PAGES=True` additionally creates separate intermediate
stage pages; those pages do not consume the final-result quota. The log is
flushed during progress. `OVERWRITE=True`
permits replacing generated output; use a new RESULTS folder to keep an old run.

`run_manifest.json` records the query and class selection for audit. Every
normal invocation starts a fresh search from the PNPRO; there is no
export-only mode. Use a new RESULTS folder to retain an earlier run.

## Packet-sequence JSON exports

`EXPORT_JSON = True` writes these files in `results/` as paths are exported.
By default, both files contain complete paths through every ordered goal.
The optional `all_goals` mode instead includes ordered endpoint prefixes in
its combined ranking:

| File | Records |
| --- | --- |
| `tcp_probes.jsonl` | One valid representative colored execution per saved path |
| `tcp_probes_color_variants.jsonl` | Every accepted bound-word variant of each saved path |

Representatives are exact records from the all-variant file, selected in the
variant automaton's deterministic order. Probe identifiers retain their
original path and variant numbers. Distinct semantic path ranks are never
merged because their projected packet bodies happen to match. The manifest
links each rank to its endpoint checkpoint. Optional separate stage pages in
final-only staged mode do not add entries to its root JSON files.

The TCP format keeps the earlier reference fields:

- Probe: `Probe`, `Domain`, `Control`, `TargetIP`, `TargetPort`, `Packets`, `Label`.
- Packet: `SequenceNum`, `Incoming`, `IP`, `TCP`.
- IP: `SrcIP`, `DstIP`, `ID`, `TTL`, `Options`.
- TCP: `SrcPort`, `DstPort`, `Window`, `Seq`, `Ack`, `Flags`, `Options`, `Data`.
- Flags: booleans for `SYN`, `ACK`, `PSH`, `FIN`, `RST`, `URG`, `ECE`.

Every actual TCP transmission appears in order in `Packets`. `Incoming=True`
means an expected modeled server reply, not a capture. Pure waits are not
packets. SYN, FIN, RST and their ACK combinations are decoded from the actual
CPN outputs. Payload bytes are Base64; the 37-byte witness is configured by
`JSON_DATA37_HEX`, and projected 0/37 classes use
`JSON_PROJECTED_PAYLOAD_LENGTH`.

Settings are at the top of the script. Runtime-dependent SEQ/ACK numbers stay
null rather than guessing the server ISN or receive window. Literal 0/2000
and configured attacker ISNs can be resolved. `JSON_ATTACKER_ISN` seeds only
the first encountered attacker color; a different attacker ISN color remains
unknown unless `JSON_ATTACKER_ISNS` supplies its own distinct number.
`JSON_TUPLE_ENDPOINTS` can map each four-tuple color to its deployment endpoints.
Unknown endpoint values remain null. Server-reaching packets use the explicit
`JSON_SERVER_TTL` witness; NIDS-only packets use `JSON_NIDS_ONLY_TTL`, which is
null until you supply a calibrated value. The script never calibrates or sends
network packets.

`JSON_INCLUDE_METADATA = False` preserves the exact reference key sets.
Set it to true to retain symbolic SEQ/ACK profiles, checksum validity, TTL
scope, tuple/ISN bindings, incarnation, trace locations and abstract waits.
The original numeric-only reference fields cannot represent all those choices.
Packet numbering excludes waits; metadata links waits to their trace position.

`EXPORT_HTML=False, EXPORT_JSON=True` supports JSON-only runs. Both JSON files
are rebuilt on a fresh run. Each completed path flushes its records, and the
manifest records committed counts and byte offsets. A caught export exception
rolls both files back to the preceding complete path. A hard process kill may
leave an uncommitted tail; manifest offsets identify the committed prefix.
There is no per-path color limit. The default retains up to 100 prefixes at
each intermediate goal and requests K complete path identities at the last
goal. Only `staged` mode applies `PATHS_PER_STAGE` to retained path identities.

For other supported PNPROs, `JSON_STYLE='auto'` uses explicit generic firing
records in `cpn_paths.jsonl` and `cpn_paths_color_variants.jsonl`. These have
`Firings` rather than fabricated TCP packets. `JSON_STYLE='tcp'` rejects an
unrecognized net; `JSON_STYLE='generic'` explicitly requests firing records.

## Included JSON-to-YAML converter

After the search:

```bash
python3 json_to_probe_yaml.py
```

It reads `results/tcp_probes.jsonl` and writes `yaml_output/`. To convert every
colored variant, change its `INPUT_JSON_FILE` to
`HERE / "results" / "tcp_probes_color_variants.jsonl"`. Generic firing JSON is
rejected clearly rather than becoming an empty packet template.

The supplied converter retains its existing packet-generation behavior: it
uses automatic sender SEQ/ACK, adds SYN options and one-second delays, and
substitutes defaults for some null fields. It does not evaluate the optional
CPN metadata, reproduce modeled waits or checksum validity, or calibrate a
NIDS-only TTL. Its YAML templates therefore do not faithfully replay every
modeled TCP distinction. The packet JSON and model metadata report the CPN
execution without claiming that the supplied sender has materialized it.

## Costs and generic use

`COST_MODE='pdf'` uses N+A+2W+kappa*T with the user-requested modified W:

- N counts packet sends in either direction once.
- A counts departures from the configured ordinary-reference automaton.
- W is 1 if an attacker packet equals the previous attacker packet; otherwise 0.
- T counts configured abstract wait units; default kappa is 1.

The first attacker packet has W=0. X,X,X gives W increments 0,1,1; X,Y,X gives
0,0,0. Replies, internal firings, waits and goal boundaries preserve previous
attacker memory. W applies to ordinary repeats too. Identity uses the actual
staged tuple, flags, sequence/payload, ACK, TTL, checksum and relevant ISN
anchors; these are symbolic colors, not numeric wire bytes. Edit
`repeat_packet_places` and `repeat_packet_conditionals` to change the schema.
Older saved policies without `w_mode` retain their original decision-history
semantics on replay. NIDS-only and invalid-checksum packets depart from the
supplied ordinary reference. Wait units are abstract, not measured seconds.

For another PNPRO, set MODEL_FILE, PAGE, goal predicates and matching event,
cost and packet fields. `COST_MODE='static'` uses configured transition costs.
For the legacy alternative-goal interface use `SEARCH_MODE='global'`,
`GOAL_SEQUENCE=[]` and GOALS. Ordered goals use the current generic query engine.

## Delivery and verification

The GUI update was checked with a 60-report fixture from the supplied reference,
including selection, search, cost filtering, Back/Forward, preserved navigation
scroll, embedded and standalone reports, all variants, ISN labels and packet
inspection. Tiny-net searches verify compact/live and noncompact exports, stage
indexes and HTML refresh without simulation. Search/model code and saved
research data were checked for preservation. Browser-script checks used a DOM
harness; a Chromium visual check was unavailable because the installed launcher
has no browser executable.

Existing small-net checks cover class selection, empty selections, product
expansion, scalar and individual per-stage quotas, reuse versus fresh ISNs across forgotten
markings, pipelined/sequential stages, RAM/SQLite storage, previous-packet W
costs, live HTML publication and fresh-run manifest recording. A fixed word
from the actual TCP lifecycle model was replayed through all three checkpoints
with ISN-only grouping: four correlated variants and cost 10. That replay is
an illustration, not a newly ranked result.

Actual-model stability checks confirm that a canonical final ACK reaches a
processed ESTABLISHED checkpoint, an in-order ACK|FIN cannot count as stable
ESTABLISHED, and the complete lifecycle fixture crosses all three checkpoints
only with their required TCP states and drained pending-processing places.

Mixed-endpoint publication was checked on the actual TCP model: one prefix
for each of the three goals produced packet counts 3, 4 and 7, three
representative JSON records and twelve correlated variant records. Each
prefix replayed against its own truncated ordered-goal query. This checks
output correctness, not the ranking of that fixed example. The active PNPRO
and cost formulas are unchanged. No full 1,000-result campaign was computed
for this update.

Individual-quota checks exercise different limits across pipelined/sequential
searches and RAM/SQLite storage, total quotas shared across parents, final
limits smaller or larger than intermediate limits, class variants outside
the path count, mandatory stable-goal checks, and final-only HTML/JSON output.
They also check optional stage pages against their own quotas and retain
scalar-quota compatibility. The goal predicates, CPN, and cost formulas are
unchanged by the quota update.

### Legacy example and historical benchmarks

The ZIP contains the single-file path finder, this README, the original
JSON-to-YAML converter, the active PNPRO and its [model README](model/README.md),
and the historical [example_result.html](example_result.html).
Its root folder matches the ZIP name: `pnpro_generic_paths_extended`.

The bundled example and the following timings use the original final-only
`SEARCH_MODE="staged"`, `PATHS_PER_STAGE=100` and
`PATH_IDENTITY="transitions"`, which groups all color bindings. They do not
measure the current [100, 100, 1000] quota configuration or class-selected grouping.

The legacy example is an actual completed three-checkpoint word of minimum cost 8,
with all 4,608 correlated color variants, markings and incarnation annotations.
The variants include more expensive colorings (cost range 8–12). It is one
completed result from a 100-per-stage run, not a 100-result campaign.

Measured on the supplied TCP model, using one Python process on a test machine
with 9.73 GiB RAM:

| Check | Measured result |
| --- | --- |
| First full word, 100-per-stage quotas | 126 seconds |
| First HTML including all 4,608 colors | 148 seconds; peak about 1.8 GiB RAM |
| First five full HTML pages | 195 seconds; peak about 2.1 GiB RAM |

The five pages contained 4,608, 11,520, 4,608, 11,520 and 2,304 variants.
The test deliberately stopped after five pages. A complete 100-result campaign
was not timed, and arbitrary queries do not have a guaranteed minute-scale
runtime. The batch test used a 5 GiB spill trigger to protect the smaller test
machine; the delivery defaults to 40 GiB for the 64 GB server.

Offline verification includes independent concrete-binding cost oracles,
weighted random nets, cycles, repeated goals, delayed color arrivals after a
stage quota, populated RAM-to-disk migration, export cost extrema, uncapped
color coverage, browser filters and forced-process-exit recovery. Historical TCP
benchmarks use the original 100-per-stage final-only mode and full colored HTML. Runtime
measurements are reported with the delivered update; a full 100-result run is
not implied by testing a smaller number of completed pages.

The JSON update also passed real lifecycle, FIN/RST, data payload and wait
checks, exact reference-schema checks, representative-subset checks, JSON-only
live and noncompact output, stage-prefix isolation, empty-output cases, caught
write-failure rollback, and fresh-rerun duplicate checks. The staged search now
supports a separate quota at every goal while retaining scalar quotas. Cost
formulas and the active PNPRO are preserved. The default accepts only complete
paths through all stable ordered goals. Optional
`all_goals` mode still supports ranking intermediate endpoint prefixes.
