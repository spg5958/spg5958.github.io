# Symbolic TCP segmentation probe generator

This ZIP contains only `tcp_segmentation.py` and this README. Everything is in one Python file; there are no helper modules, external geometry files, command-line settings, or third-party packages. Use Python 3.10 or newer.

Edit the variables at the top, then run:

```bash
python3 tcp_segmentation.py
```

Each run writes only two files:

- `results/index.html` — self-contained browser with dark/light mode, Back navigation, symbolic packet diagrams, filters, bundles, and geometry coverage.
- `results/results.json` — complete symbolic plans, TLS payloads, symbol bindings, search counts/cutoffs, validation report, and source hash.

Open `results/index.html` in a browser. On macOS, use `open results/index.html`. No local web server is required. The script works from another terminal directory; relative output paths are resolved beside the Python file.

Packet-exchange SVGs, byte-interval SVGs, a packet CSV, and the future trial plan are available through download buttons in the page. They are **not automatically written** into the results folder. The script does not delete files left by older versions; use a fresh folder if you want it to contain exactly these two files.

The generator runs offline. It does not send packets, calibrate TTL, replay Linux TCP, or measure any DPI.

## Domains can have different lengths

For example:

```python
TARGET_HOSTNAME = "a.co"
BENIGN_HOSTNAME = "long-benign-domain.example"
```

The two names do not need equal lengths or matching dot positions. Valid DNS names of 1–253 ASCII bytes are supported, with at most 63 bytes per label. The previous ten-byte minimum is removed. Unicode names are converted with Python's built-in IDNA codec; uppercase names are lowercased and one final DNS dot is removed. Lengths are measured in the resulting ASCII bytes. IP address literals are rejected.

The program serializes each complete TLS 1.2 ClientHello independently, including its own correct SNI lengths. It derives hostname offsets by parsing those bytes.

When the names have different lengths, the program adds a zero-filled **TLS padding extension** to both records. The shorter record gets more padding; the longer one gets an empty padding payload. A padding extension still has a four-byte header when its payload is empty. This gives both complete records the same total length and allows matched controls to use the same TCP interval geometry.

Padding does **not** make the actual hostname fields equal in length. SNI length fields and later extension positions still differ. Consequently:

- The complete all-target and all-benign controls are independently valid TLS templates.
- A mixture of their packet payloads may reconstruct malformed TLS, depending on which conflicting bytes a reassembler keeps.
- Unequal-length experiments include TLS framing ambiguity as well as hostname-byte ambiguity. They are explicitly labeled in the HTML and JSON; they are not described as hostname-letter-only tests.

No reconstruction-policy predictions are generated.

## SNI-relative intervals

`SNI` means the beginning of the hostname field. `SNI+N` means **N bytes after that position**. Packet diagrams, tables, CSV downloads, and JSON packet boundaries use this notation:

```text
P1: [SNI+2, SNI+8)
SEQ = CLIENT_ISN + 1 + SNI+2
```

This example carries six bytes, starting two bytes after SNI. `[a,b)` includes a and excludes b. Plain `SNI` is used for a zero offset; `SNI-2` refers to two bytes before the hostname, in TLS framing. `TLS_START` and `TLS_END` mark the complete record boundaries.

`SNI+8` always means eight **bytes**, not a fraction of the hostname. Internally, adaptive landmarks and geometry examples can use hostname proportions; the saved plans show their calculated byte offsets. A one-eighth landmark on a 16-byte hostname therefore appears as `SNI+2`. On a 24-byte hostname it appears as `SNI+3`. Replacing its label with `SNI+8` would change the packet's range, so this version preserves the actual ranges while simplifying the notation.

| Name | Meaning |
|---|---|
| `SNI` | Beginning of both hostname fields. |
| `SNI+8` | Eight bytes after the shared hostname start. |
| `SNI-2` | Two bytes before the hostname start. |
| `TLS_START` | Beginning of the complete TCP payload stream. |
| `TLS_END` | End of both complete, equal-total-length TLS records. |
| `TARGET_SNI_END` | End of the target hostname: `SNI + target byte length`. |
| `BENIGN_SNI_END` | End of the benign hostname: `SNI + benign byte length`. |
| `SNI_END` | End of the longer hostname; retained as a reference definition. |

The program calculates all byte bindings after serializing the current domain pair. JSON records those bindings once; the HTML keeps them in an expandable definitions table. Explicit `SNI+N` and `SNI-N` boundaries are also understood by the code's interval resolver, provided they fall within the complete record.

**Both templates share the same TCP sequence axis.** `SNI+8` refers to the same stream position for target and benign packets. It is not independently remapped for each template. After the shorter hostname's own end, a shared interval can include later TLS bytes from that template; the SNI substring column includes only actual hostname bytes.

If the names are identical, no differing hostname bytes exist and difference landmarks fall back to the whole hostname span. Such inputs cannot create target/benign byte conflicts.

Change the domain variables and rerun the generator to regenerate bindings and payloads. Do not reuse old literal payload bytes merely by editing the bindings.

## Reading the corrected byte-interval diagrams

The horizontal axis is a linear map of bytes in the serialized TLS record, starting at `TLS_START`. TCP/IP headers are outside this axis. `SNI` marks the first hostname byte within the SNI extension, not the start of the whole extension.

The first two reference rows show the complete target (`T`) and benign (`B`) ClientHello templates. Packet rows below them appear in send order and show only their own payload intervals on exactly the same coordinate axis.

- **Gray** rectangles contain TLS fields outside that template's hostname.
- **Orange / teal** cells contain hostname bytes copied from `T` / `B`.
- Each character is centered in its actual one-byte cell. A hostname label is never placed at the start of a packet that also carries preceding TLS fields.
- The packet label `T` or `B` identifies the source template; it does not mean every byte in the packet belongs to the domain name.
- Each template's own `sni_start` and `sni_end` determine its colored extent. For unequal-length names, bytes beyond the shorter hostname remain gray even when the other template has hostname text at those same offsets. Both name-end markers are shown separately.
- Long records scroll horizontally rather than compressing letters into overlapping text or omitting a hostname suffix. Hover over a byte to see its symbolic offset and hexadecimal value.

For the example packet `[TLS_START, SNI+2)` from the target template, the long prefix is gray and only the final two hostname cells contain `a` and `b`, immediately after `SNI`. For `[SNI+4, TLS_END)` from the benign template, `xygh.example` occupies its real hostname cells, followed by gray TLS fields.

Use **Download interval SVG** to save this corrected diagram as a standalone vector image. This update changes visualization only: interval bindings, payloads, packet schedules, search, probe selection, and bundles are unchanged.

## Common-region labels in cut symbols

Each domain pair is partitioned into maximal runs on the shared SNI byte axis:

- `COMMON_1`, `COMMON_2`, ... contain identical bytes at the same offsets.
- `DIFF_1`, `DIFF_2`, ... contain positions where both names have bytes but disagree.
- `TARGET_ONLY_1` or `BENIGN_ONLY_1` marks a tail beyond the other hostname's end.

For the defaults:

| Region | Interval | Target | Benign |
|---|---|---|---|
| `COMMON_1` | `[SNI, SNI+4)` | `abcd` | `abcd` |
| `DIFF_1` | `[SNI+4, SNI+6)` | `ef` | `xy` |
| `COMMON_2` | `[SNI+6, SNI+16)` | `gh.example` | `gh.example` |

A cut now has an explanatory label such as:

```text
SNI+2 {COMMON_1+2}
SNI+4 {COMMON_1_END | DIFF_1_START}
SNI+8 {COMMON_2+2}
```

`COMMON_2+2` means two bytes into the second common region. `_START` and `_END` identify its boundaries. At a shared boundary, the full label includes the end of the left region and the start of the right region. Diagrams use a shorter label, preferring a common-region label where available. Cuts outside the hostname span are labeled `TLS_PREFIX` or `TLS_SUFFIX`.

The original `SNI+N` coordinate stays visible and remains the authoritative packet boundary. JSON packet records add `start_region`, `end_region`, `start_label`, and `end_label`; the region map and start/end aliases are recorded once in template metadata. The HTML shows the region map, labels the packet arrows and interval plot, and includes full cut labels in the packet table. CSV downloads include region columns. Search can match region names.

These are annotations of the existing search: they do not add cut positions, move bytes, change checksums, or alter the selected default programs. Region detection handles all matching runs, including multiple interior common regions, rather than only a prefix and suffix.

“Common” means equality at the **same SNI-relative byte positions**. A suffix like `.example` that appears at different offsets in different-length names is shared text but is not interchangeable at the same TCP sequence positions; it is not labeled as an aligned common region. After the shorter hostname ends, remaining hostname bytes are labeled target-only/benign-only instead of being compared with TLS extension bytes.

## Twelve editable variables

Each parameter has its own ordinary Python variable. No `CONFIG` object is used.

| Variable | Default | Meaning |
|---|---|---|
| `TARGET_HOSTNAME` | `"abcdefgh.example"` | Target domain used in template T. |
| `BENIGN_HOSTNAME` | `"abcdxygh.example"` | Benign domain used in template B; its length may differ. |
| `PROBES_TO_KEEP` | `1000` | Maximum final packet programs saved; not a geometry-search stopping count. |
| `MAX_DATA_PACKETS` | `6` | Maximum data packets per program, including every duplicate, overlap, framing segment, and gap fill. This profile supports 1–8. |
| `MAX_HOLES` | `2` | Maximum simultaneous missing regions with data beyond them. The unreceived future suffix is not counted as a hole. |
| `SEARCH_SECONDS` | `120.0` | History-search deadline, measured from generation start. Validation and output generation take extra time. |
| `MAX_SEARCH_NODES` | `80000` | Search-call limit per exact data-packet count, including empty/partial histories. The logged count includes the first call beyond the limit. |
| `MAX_GEOMETRIES_PER_LARGE_BUDGET` | `350` | Completed geometries per packet count above three. Counts 1–3 bypass this cap but still obey time/node limits. |
| `SEARCH_EVERY_SNI_BYTE` | `False` | `True` adds every byte boundary of the shared SNI span. `False` uses domain-derived difference landmarks, the middle, both hostname ends, and stream endpoints. |
| `REPETITIONS_PER_TRIAL` | `3` | Planned repetitions of the mixed test, all-target control, and all-benign control. |
| `MAX_TCP_PAYLOAD_BYTES` | `1200` | Maximum packet payload. This profile also requires the entire padded record to fit this bound. |
| `OUTPUT_FOLDER` | `"results"` | Output folder, relative to the script or an absolute path. |

Some symbols coincide for a given domain pair. The search deduplicates their resolved byte positions. Full-byte mode adds relative names such as `SNI+1`; it does not remove search limits or make payload sampling exhaustive.

## Algorithm and examples

1. Normalize the domain names and serialize independently valid ClientHello templates. Equalize total record lengths with padding only when needed.
2. Bind symbolic boundaries to the shared byte stream. Difference landmarks come from the actual domain pair, not assumed letter positions.
3. Use basic backtracking to build ordered interval histories: choose an interval, check prefix holes, explore another packet, then undo the last choice.
4. At an exact packet budget, retain only histories covering the complete shared record extent. The coverage engine uses resolved offsets and a bit mask internally.
5. Add symbolic overlap/gap examples and up to 19 descriptive geometry fixtures. Fixtures use fractions of the SNI span. If short names collapse distinct fixture positions, skip that fixture and record the reason. Missing framing/gap segments are explicit and count toward the packet bound.
6. Sample alternating and single-template-flip payload assignments. Add TTL/checksum families, deduplicate resolved ordered packet descriptions, and retain structural variety.
7. Choose small bundles greedily by newly covered structural features per nominal execution cost.
8. Independently validate TLS lengths, zero-filled padding, symbolic bindings, literal slices, prefix holes, complete coverage, costs, and reconstruction of both full controls. Write the two output files.

All three families remain: server-expiring TTL with valid checksums, full TTL with invalid checksums, and server-expiring TTL with a mixed checksum schedule. In the mixed-checksum family, B packets are invalid; an all-T program marks its first packet invalid. Controls preserve that schedule when their payload sources are replaced.

Nominal cost is `data packets + 4` per connection: three handshake packets and one client reset. Planned execution cost includes three trial types and the declared repetitions. Actual wire counts, route calibration, retransmissions, and waits remain unmeasured.

The same bounded sampling defaults are used: up to four assignments per named fixture; up to 20 representatives per family/packet-count/hole-count group before filling by structural tags; checksum expansion from eligible entries among the first 450 parents in a sample of size up to `max(2 * PROBES_TO_KEEP, 2000)`. General bundles use up to six connections; the split-SNI bundle uses up to two. These fixed rules are recorded in JSON.

All application-data packets still either expire before Linux or carry invalid TCP checksums. The ordinary handshake and cleanup reach the server. Full-TTL valid-checksum application-data probes and Linux data reassembly are outside this generator's current profile.

## Reading the log and results

`budget` is an exact data-packet count. `nodes` counts search calls. `geometries` counts complete ordered interval histories before payload expansion and final selection.

`cutoff=None` means that finite geometry budget completed within the selected symbolic vocabulary. `geometry_limit`, `node_limit`, and `time_limit` report early stopping. Backtracking remains exponential in the worst case; a small endpoint vocabulary, resource caps, and bounded samples keep the supplied run manageable.

`Validation: PASS` confirms offline structural checks, not live DPI or Linux behavior. The independent validator also compares the numeric coverage engine with a separate exhaustive enumeration on a tiny domain.

This byte-offset notation update preserves the preceding symbolic version's resolved packet programs, signatures, and bundle membership for unchanged settings. The earlier symbolic generalization changed the original selection, so identifiers from those older versions are not interchangeable. Regenerate results with the included code.

The default domain pair still generates 1,000 plans and 9,000 future trial entries (1,000 × three types × three repetitions). Trial entries are generated on demand by the webpage's JSONL download button, so no extra automatic file is needed. All actual observations remain empty.

Search counts and program selection can differ for other domain pairs, especially when symbols coincide or node/time limits are reached. No globally exhaustive payload search, globally cheapest bundle, or guaranteed DPI distinction is claimed.

Old outputs in an existing folder are left untouched except for replacing `index.html` and `results.json`; the new script creates no CSVs, BINs, per-probe SVG directories, separate reports, or metadata files.

## Sources

- [RFC 6066, section 3: SNI hostname fields](https://www.rfc-editor.org/rfc/rfc6066.html#section-3).
- [RFC 7685, section 3: ClientHello padding](https://www.rfc-editor.org/rfc/rfc7685.html#section-3).
- [Knuth's basic backtracking framework](https://www.informit.com/articles/article.aspx?p=3150366&seqNum=5).
- [Dharmapurikar and Paxson: TCP reassembly geometry](https://www.usenix.org/legacy/event/sec05/tech/full_papers/dharmapurikar/dharmapurikar.pdf). The embedded cases are descriptive fixtures, not a verified Figure 4 A–T letter mapping.
