# TCP probes: nine initial ISN combinations

This corrects the previous bundle, which declared three ISN colors per side
but fixed the initial marking to attacker red and server blue. That marking
allowed one ISN pair, so each probe had one reachable variant.

## Run

Keep the files together, including the model/ folder. Python 3.11 or newer is
required; both scripts use only the standard library.

```bash
python3 pnpro_paths.py
python3 json_to_probe_yaml.py
```

Open results_semantic/index.html. The JSON-to-YAML converter writes templates
to yaml_output/. By default it reads tcp_probes.jsonl, one representative per
probe. To convert every ISN variant, change its INPUT_JSON_FILE to
HERE / "results_semantic" / "tcp_probes_color_variants.jsonl". Parameters remain at the top of each script. The supplied
scripts do not send packets.

## What changed in the CPN

| Role | Initial ISN choices |
|---|---|
| Attacker, IRS, L_ISN | red, orange, gold |
| Server, ISS, R_ISN | blue, teal, purple |

Both ISN places now start empty. A single ordinary setup marker in
ISN_INIT_NETWORK enables INITIALIZE_ISNS_NETWORK. This immediate transition
has priority 2 and zero packet cost. Its free IRS and ISS bindings select one
color from each domain, giving all nine combinations. It consumes the setup
marker and creates exactly one token in each ISN place; it cannot run again.
These are genuine simulated branches, not synthetic variants added to export.

The addition is one setup place, one setup transition and three arcs. All
existing TCP transitions, guards and arcs are unchanged, including the
attacker's server-ISN knowledge rules. This is initialization of symbolic
ISNs, not an additional TCP packet or a server-initiated connection.

The two selected identities remain fixed for the execution, including any
reconnection already supported by this model. This change does not introduce
selection of fresh ISNs on reconnection or numeric ordering between ISN colors.

## Probe identity and presentation

K = 1000 counts distinct semantic probes. SEQ/window profiles, ACK profiles,
flags and payload profiles still define separate probes. Only consistent ISN
renamings remain variants, and reuse versus a new identity remains significant.
The current TCP query therefore has nine reachable ISN variants per probe.
The HTML lists the actual attacker/server colors above each variant diagram
and the representative diagram. Exact colored bindings and selected markings
remain available by clicking packets and inspecting internal firings.

Initialization costs zero, so shortest packet costs are unchanged. The engine
simulates all enabled colored bindings. Exact reverse-Dijkstra remaining costs
speed enumeration on reweighted prefixes (equivalently A*). Plain uniform-cost
enumeration is available with USE_EXACT_GOAL_DISTANCES = False. MAX_MARKINGS is
now 600000 to accommodate the nine sets of concrete ISN markings; limits abort
explicitly rather than discard bindings. Enumerating all nine branches costs
more time and memory than the previous fixed-pair model.

## Output files

- results_semantic/index.html: dark probe browser, nine ISN variants per probe,
  server state changes and clickable markings.
- tcp_probes_color_variants.jsonl in that folder: all ISN variants, one record
  per probe/variant (9000 records for the checked 1000-probe query).
- tcp_probes.jsonl: one valid representative ISN variant per
  ranked semantic probe (1000 records for that query). The first variant in
  deterministic bound-word order is selected. Its original Probe identifier,
  including variant:000001, is retained for matching the execution graph.
  Distinct SEQ/ACK probes stay separate even when null header fields make their
  projected JSON packet bodies identical.
  Both files retain the reference-only schema; unresolved numeric SEQ/ACK may
  be null. Set EXPORT_JSON_NO_COLOR_VARIANTS = False to omit the one-per-probe
  tcp_probes.jsonl file.
  EXPORT_JSON = False disables both JSON exports.
- execution_graphs.jsonl: exact correlated firings, bindings and symbolic
  packet descriptions needed to recover unresolved header choices.
- paths.csv and paths.jsonl: ranked semantic probe identities and packet costs.
- markings.json: exact token contents referenced by the execution graphs.
- search_summary.json: status, settings, counts and model/source hashes.
- example_probe.json: first JSON record, indented.

The CPN remains a finite symbolic TCP abstraction. These outputs describe the
model; they are not live Linux measurements.

## Included files

- pnpro_paths.py: simulator, search and HTML/JSON exporters in one Python file.
- model/tcp_no_checksum_listening.PNPRO: corrected nine-choice initialization.
- json_to_probe_yaml.py: your supplied converter, with bundle-relative paths.
- README.md: these instructions.

## Supplied YAML converter limitation

Your converter is included with its existing packet-generation behavior. It
puts source SEQ/ACK values in comments and relies on automatic sender logic;
it does not recover symbolic choices from execution_graphs.jsonl. Thus it can
produce identical YAML for probes with different SEQ/window or ACK behavior.
It also adds SYN options and a one-second delay to every packet. Its output
is an automatic-header template, not a faithful replay of every modeled probe.
Nine ISN-color variants are semantically equivalent; different SEQ/ACK probe
profiles must still be preserved by an expression-aware converter and sender.

## Verification

The full checked run produced 1000 probes and 9000 all-variant JSON records, with exactly
nine distinct initial ISN pairs per probe. Every variant keeps its selected
ISNs fixed and has a connected successful execution. All 1000 ranked probe
identities and packet costs match the preceding fixed-pair run. All 108108
exported firings replayed through the original Python firing engine on the
updated PNPRO, with stable TCP_ESTABLISHED endpoints. The 20 existing identity
and generic-engine checks passed, along with the nine-choice startup and
browser-label checks. Native GreatSPN and live Linux conformance were not tested.

The additional representative-only JSON export was checked against the full
9000-record output: it keeps exactly the first original record for each of
the 1000 probe ranks. Export-toggle, overwrite cleanup, empty-result and
zero-packet cases were also checked on small nets. The CPN, firing engine,
search algorithm, variant enumeration and packet-record schema are unchanged
by this export-only update.
