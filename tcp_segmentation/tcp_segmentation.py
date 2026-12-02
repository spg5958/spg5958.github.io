#!/usr/bin/env python3
"""Offline TCP segmentation research: symbolic intervals, two output files.

Edit the variables below, then run: python3 tcp_segmentation.py
All code and geometry examples are in this file. Standard library only.
No packets are transmitted and no real DPI outcomes are measured.
"""
from __future__ import annotations

from collections import Counter, defaultdict
import contextlib
import hashlib
import html
import io
import ipaddress
import itertools
import json
import math
from pathlib import Path
import platform
import struct
import sys
import time


# 1. EDIT THESE VARIABLES. Target and benign hostnames may have different lengths.
TARGET_HOSTNAME = "abcdefgh.example"
BENIGN_HOSTNAME = "abcdxygh.example"
PROBES_TO_KEEP = 1_000       # Maximum final programs; independent of search limits.
MAX_DATA_PACKETS = 6        # Per program; includes every framing/gap-fill packet.
MAX_HOLES = 2               # Missing regions with received bytes beyond them.
SEARCH_SECONDS = 120.0      # History-search deadline; validation/HTML take extra time.
MAX_SEARCH_NODES = 80_000   # Search calls for each exact data-packet count.
MAX_GEOMETRIES_PER_LARGE_BUDGET = 350  # Complete histories per count above three.
SEARCH_EVERY_SNI_BYTE = False  # True: add all byte boundaries in the SNI span.
REPETITIONS_PER_TRIAL = 3   # Planned test/all-target/all-benign repetitions.
MAX_TCP_PAYLOAD_BYTES = 1_200  # Each segment must fit; this profile also fits one record.
OUTPUT_FOLDER = "results"  # Only index.html and results.json are written here.


def output_directory():
    folder = Path(OUTPUT_FOLDER).expanduser()
    if not folder.is_absolute():
        folder = Path(__file__).resolve().parent / folder
    return folder.resolve()


def normalize_hostname(value):
    """Use the ASCII DNS form carried by SNI; accept IDNA-convertible names."""
    if not isinstance(value, str) or not value:
        raise ValueError("Each hostname must be a nonempty DNS name.")
    try:
        name = value[:-1] if value.endswith(".") else value
        hostname = name.encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError) as error:
        raise ValueError("A hostname cannot be converted to an ASCII DNS name.") from error
    if not 1 <= len(hostname) <= 253:
        raise ValueError("A hostname must contain 1..253 ASCII bytes after IDNA conversion.")
    for label in hostname.split("."):
        if (not 1 <= len(label) <= 63
                or not label[0].isalnum() or not label[-1].isalnum()
                or any(not (character.isalnum() or character == "-") for character in label)):
            raise ValueError("Hostnames must have valid DNS labels of at most 63 bytes.")
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        raise ValueError("SNI needs a DNS hostname, not an IP address literal.")
    return hostname


def validate_parameters():
    """Check the twelve editable settings; no equal-length or dot-position rule."""
    for name, value in (
        ("PROBES_TO_KEEP", PROBES_TO_KEEP), ("MAX_DATA_PACKETS", MAX_DATA_PACKETS),
        ("MAX_SEARCH_NODES", MAX_SEARCH_NODES),
        ("MAX_GEOMETRIES_PER_LARGE_BUDGET", MAX_GEOMETRIES_PER_LARGE_BUDGET),
        ("REPETITIONS_PER_TRIAL", REPETITIONS_PER_TRIAL),
        ("MAX_TCP_PAYLOAD_BYTES", MAX_TCP_PAYLOAD_BYTES),
    ):
        if type(value) is not int or value <= 0:
            raise ValueError(f"{name} must be a positive integer.")
    if MAX_DATA_PACKETS > 8:
        raise ValueError("MAX_DATA_PACKETS must be in 1..8 for this profile.")
    if type(MAX_HOLES) is not int or MAX_HOLES < 0:
        raise ValueError("MAX_HOLES must be a nonnegative integer.")
    if (isinstance(SEARCH_SECONDS, bool) or not isinstance(SEARCH_SECONDS, (int, float))
            or not math.isfinite(SEARCH_SECONDS) or SEARCH_SECONDS <= 0):
        raise ValueError("SEARCH_SECONDS must be positive and finite.")
    if type(SEARCH_EVERY_SNI_BYTE) is not bool:
        raise ValueError("SEARCH_EVERY_SNI_BYTE must be True or False.")
    if not isinstance(OUTPUT_FOLDER, (str, Path)) or not str(OUTPUT_FOLDER).strip():
        raise ValueError("OUTPUT_FOLDER must be a nonempty folder path.")
    normalize_hostname(TARGET_HOSTNAME)
    normalize_hostname(BENIGN_HOSTNAME)


# 2. TLS SERIALIZATION. Padding aligns total record sizes, never TCP byte positions.
def u16(value):
    return struct.pack("!H", value)


def parse_hello(record):
    """Read the emitted TLS structure and derive its actual SNI position/length."""
    assert record[0] == 22 and record[5] == 1
    assert int.from_bytes(record[3:5], "big") == len(record) - 5
    assert int.from_bytes(record[6:9], "big") == len(record) - 9
    position = 9 + 2 + 32
    position += 1 + record[position]
    cipher_bytes = int.from_bytes(record[position:position + 2], "big")
    assert cipher_bytes > 0 and cipher_bytes % 2 == 0
    position += 2 + cipher_bytes
    position += 1 + record[position]
    extensions_end = position + 2 + int.from_bytes(record[position:position + 2], "big")
    assert extensions_end == len(record)
    position += 2
    hostname_info = None
    extension_types = set()
    while position < extensions_end:
        kind = int.from_bytes(record[position:position + 2], "big")
        size = int.from_bytes(record[position + 2:position + 4], "big")
        assert kind not in extension_types
        extension_types.add(kind)
        position += 4
        assert position + size <= extensions_end
        if kind == 0:
            assert int.from_bytes(record[position:position + 2], "big") == size - 2
            assert record[position + 2] == 0
            length = int.from_bytes(record[position + 3:position + 5], "big")
            assert length == size - 5
            start = position + 5
            hostname_info = (start, length, record[start:start + length].decode("ascii"))
        elif kind == 21:
            assert not any(record[position:position + size])  # RFC 7685: zero bytes.
        position += size
    assert position == extensions_end and hostname_info is not None
    return hostname_info


def serialize_hello(hostname, padding_bytes=None):
    """Serialize TLS 1.2; padding_bytes=None omits the padding extension.

    An integer adds extension 21 with that many zero bytes. Zero is valid and
    still adds the extension's four-byte header (RFC 7685, section 3).
    """
    hostname = normalize_hostname(hostname)
    host = hostname.encode("ascii")
    name = b"\x00" + u16(len(host)) + host
    names = u16(len(name)) + name
    extensions = (
        u16(0) + u16(len(names)) + names
        + b"\x00\x0a\x00\x04\x00\x02\x00\x17"
        + b"\x00\x0b\x00\x02\x01\x00"
        + b"\x00\x0d\x00\x06\x00\x04\x04\x01\x04\x03"
    )
    if padding_bytes is not None:
        assert type(padding_bytes) is int and 0 <= padding_bytes <= 65_535
        extensions += u16(21) + u16(padding_bytes) + b"\x00" * padding_bytes
    body = (
        b"\x03\x03" + bytes(range(32)) + b"\x00"
        + u16(4) + b"\xc0\x2f\x00\x9c" + b"\x01\x00"
        + u16(len(extensions)) + extensions
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    record = b"\x16\x03\x01" + u16(len(handshake)) + handshake
    start, length, parsed = parse_hello(record)
    assert parsed == hostname
    return record, start, length


def build_template_pair():
    """Build two independently valid templates with the same TCP stream extent.

    Different hostname lengths change SNI length fields and shift later TLS
    extensions. RFC 7685 padding equalizes total record length, not those fields.
    Mixed payloads can therefore reconstruct malformed TLS; controls remain valid.
    """
    names = {"T": normalize_hostname(TARGET_HOSTNAME),
             "B": normalize_hostname(BENIGN_HOSTNAME)}
    base = {key: serialize_hello(name) for key, name in names.items()}
    unequal = len(names["T"]) != len(names["B"])
    largest = max(len(record) for record, _, _ in base.values())
    templates = {}
    for key, name in names.items():
        padding = largest - len(base[key][0]) if unequal else None
        record, start, length = serialize_hello(name, padding)
        templates[key] = {
            "hostname": name, "record": record, "sni_start": start,
            "sni_length": length, "sni_end": start + length,
            "padding_bytes": padding,
        }
    target, benign = templates["T"], templates["B"]
    assert len(target["record"]) == len(benign["record"])
    assert target["sni_start"] == benign["sni_start"]
    if len(target["record"]) > MAX_TCP_PAYLOAD_BYTES:
        raise ValueError("MAX_TCP_PAYLOAD_BYTES must fit the complete padded ClientHello.")
    return templates


# 3. SYMBOLIC COORDINATES. Both templates share one TCP sequence-number axis.
def fractional_symbol(index, span_length):
    """Scale an internal fixture fraction, then name its actual byte offset."""
    offset = span_length * index // 16
    return "SNI" if offset == 0 else f"SNI+{offset}"


def relative_symbol(position, layout):
    """Use byte-relative notation without changing the resolved stream position."""
    if position == 0:
        return "TLS_START"
    if position == layout["record_length"]:
        return "TLS_END"
    offset = position - layout["bindings"]["SNI"]
    if offset == 0:
        return "SNI"
    return f"SNI+{offset}" if offset > 0 else f"SNI{offset}"


def resolve_position(symbol, layout):
    """Resolve a known landmark or an explicit SNI+N / SNI-N byte offset."""
    positions = layout["bindings"]
    if symbol in positions:
        return positions[symbol]
    if isinstance(symbol, str) and symbol.startswith(("SNI+", "SNI-")):
        digits = symbol[4:]
        if digits and digits.isascii() and digits.isdecimal():
            distance = int(digits) * (1 if symbol[3] == "+" else -1)
            position = positions["SNI"] + distance
            if 0 <= position <= layout["record_length"]:
                positions[symbol] = position
                layout["definitions"][symbol] = f"SNI {distance:+d} byte(s)"
                return position
    raise ValueError(f"Unknown or out-of-record boundary: {symbol!r}")


def compare_sni_regions(templates, layout):
    """Find maximal runs of equal/different bytes on the shared SNI axis.

    Matching text at different offsets is not an aligned common region.
    Once one hostname ends, the other name's bytes are target-only/benign-only;
    they must not be compared against that shorter template's TLS framing.
    """
    target = templates["T"]["hostname"]
    benign = templates["B"]["hostname"]
    kinds = []
    for offset in range(max(len(target), len(benign))):
        if offset >= len(target):
            kind = "benign_only"
        elif offset >= len(benign):
            kind = "target_only"
        else:
            kind = "common" if target[offset] == benign[offset] else "different"
        kinds.append(kind)
    prefixes = {"common": "COMMON", "different": "DIFF",
                "target_only": "TARGET_ONLY", "benign_only": "BENIGN_ONLY"}
    counts = Counter()
    regions = []
    start = 0
    while start < len(kinds):
        end = start + 1
        while end < len(kinds) and kinds[end] == kinds[start]:
            end += 1
        kind = kinds[start]
        counts[kind] += 1
        name = f"{prefixes[kind]}_{counts[kind]}"
        absolute_start = layout["bindings"]["SNI"] + start
        absolute_end = layout["bindings"]["SNI"] + end
        start_symbol = relative_symbol(absolute_start, layout)
        end_symbol = relative_symbol(absolute_end, layout)
        regions.append({
            "name": name, "kind": kind,
            "start": start_symbol, "end": end_symbol,
            "start_offset": start, "end_offset": end,
            "interval": f"[{start_symbol}, {end_symbol})",
            "target_text": target[start:end], "benign_text": benign[start:end],
        })
        # These aliases explain existing cuts; they are not new search endpoints.
        for suffix, position in (("START", absolute_start), ("END", absolute_end)):
            alias = f"{name}_{suffix}"
            layout["bindings"][alias] = position
            layout["definitions"][alias] = f"{suffix.lower()} of {name}, a {kind.replace('_', ' ')} hostname region"
        for symbol, position in ((start_symbol, absolute_start), (end_symbol, absolute_end)):
            layout["bindings"][symbol] = position
            layout["definitions"].setdefault(symbol, f"SNI {position - layout['bindings']['SNI']:+d} byte(s)")
        start = end
    return regions


def describe_sni_cut(symbol, layout):
    """Explain a boundary without replacing its exact SNI+N coordinate.

    A shared boundary can end one region and start the next; keep both labels.
    A short common-first label fits diagrams, while the full label keeps all
    adjacent-region information in the table and JSON.
    """
    position = resolve_position(symbol, layout)
    cache = layout["cut_annotation_cache"]
    if position in cache:
        return cache[position]
    offset = position - layout["bindings"]["SNI"]
    labels = []
    for region in layout["regions"]:
        start, end = region["start_offset"], region["end_offset"]
        if not start <= offset <= end:
            continue
        if offset == start:
            alias = region["name"] + "_START"
        elif offset == end:
            alias = region["name"] + "_END"
        else:
            alias = region["name"] + f"+{offset - start}"
        labels.append(alias)
    if not labels:
        labels = ["TLS_PREFIX" if offset < 0 else "TLS_SUFFIX"]
    compact = next((label for label in labels if label.startswith("COMMON_")), labels[-1])
    coordinate = relative_symbol(position, layout)
    result = {"compact": compact, "labels": labels,
              "label": coordinate + " {" + " | ".join(labels) + "}"}
    cache[position] = result
    return result


def build_symbolic_layout(templates):
    """Derive search landmarks, then label their actual SNI-relative byte offsets."""
    target, benign = templates["T"], templates["B"]
    start = target["sni_start"]
    span_length = max(target["sni_length"], benign["sni_length"])
    record_length = len(target["record"])
    target_host = target["hostname"].encode("ascii")
    benign_host = benign["hostname"].encode("ascii")
    differing = [i for i in range(span_length)
                 if target_host[i:i + 1] != benign_host[i:i + 1]]
    first = min(differing) if differing else 0
    last = max(differing) + 1 if differing else span_length
    # Named landmarks remain internal conveniences for the adaptive search.
    # Packet intervals and public endpoint labels use SNI+N, where N is bytes.
    bindings = {
        "TLS_START": 0, "SNI": start, "SNI_END": start + span_length,
        "TARGET_SNI_END": target["sni_end"], "BENIGN_SNI_END": benign["sni_end"],
        "TLS_END": record_length, "SNI_DIFF_START": start + first,
        "SNI_DIFF_END": start + last, "SNI_DIFF_MIDDLE": start + (first + last) // 2,
        "BEFORE_DIFF_MIDDLE": start + first // 2, "SNI_MIDDLE": start + span_length // 2,
    }
    definitions = {
        "TLS_START": "Beginning of the shared TCP payload stream",
        "SNI": "Beginning of both hostname fields",
        "SNI_END": "End of the longer hostname field",
        "TARGET_SNI_END": "SNI + target hostname byte length",
        "BENIGN_SNI_END": "SNI + benign hostname byte length",
        "TLS_END": "End of both complete, equal-total-length TLS records",
    }
    for index in range(1, 16):
        offset = span_length * index // 16
        symbol = fractional_symbol(index, span_length)
        bindings[symbol] = start + offset
        definitions[symbol] = "Beginning of both hostname fields" if offset == 0 else f"SNI + {offset} byte(s)"
    search_names = ["TLS_START", "SNI", "SNI_END", "TLS_END",
                    "TARGET_SNI_END", "BENIGN_SNI_END", "BEFORE_DIFF_MIDDLE",
                    "SNI_DIFF_START", "SNI_DIFF_MIDDLE", "SNI_DIFF_END", "SNI_MIDDLE"]
    if SEARCH_EVERY_SNI_BYTE:
        for offset in range(span_length + 1):
            name = "SNI" if offset == 0 else f"SNI+{offset}"
            bindings[name] = start + offset
            definitions[name] = "Beginning of both hostname fields" if offset == 0 else f"SNI + {offset} byte(s)"
            search_names.append(name)
    offsets = sorted({bindings[name] for name in search_names})
    layout = {
        "bindings": bindings, "definitions": definitions, "canonical": {},
        "search_offsets": offsets, "sni_length": span_length,
        "record_length": record_length,
        "sni_differing_positions": [start + i for i in differing],
    }
    for position in set(bindings.values()):
        name = relative_symbol(position, layout)
        bindings[name] = position
        definitions.setdefault(name, f"SNI {position - start:+d} byte(s)")
        layout["canonical"][position] = name
    layout["search_symbols"] = [layout["canonical"][position] for position in offsets]
    layout["regions"] = compare_sni_regions(templates, layout)
    layout["cut_annotation_cache"] = {}
    return layout


def resolve_history(symbolic_history, layout):
    """Use one shared byte coordinate for every target/benign packet."""
    return [(resolve_position(start, layout), resolve_position(end, layout))
            for start, end in symbolic_history]


def symbolize_history(history, layout):
    return tuple((relative_symbol(start, layout), relative_symbol(end, layout))
                 for start, end in history)


def merge_intervals(intervals):
    """Return the union of overlapping or adjacent intervals."""
    merged = []
    for start, end in sorted(intervals):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))
    return merged

def geometry_state(intervals, length):
    """Count missing regions before received bytes; do not count a future suffix."""
    merged = merge_intervals(intervals)
    cursor = 0
    holes = []
    for start, end in merged:
        if start > cursor:
            holes.append([cursor, start])
        cursor = end
    frontier = merged[0][1] if merged and merged[0][0] == 0 else 0
    return {
        "coverage": [list(interval) for interval in merged],
        "holes": holes,
        "hole_count": len(holes),
        "frontier": frontier,
        "complete": merged == [(0, length)],
    }

def pair_relation(old, new):
    """Describe the new segment's boundaries relative to an earlier segment."""
    old_start, old_end = old
    new_start, new_end = new
    if new == old:
        return "equal"
    if new_end < old_start:
        return "before"
    if new_end == old_start:
        return "meets_left"
    if new_start > old_end:
        return "after"
    if new_start == old_end:
        return "meets_right"
    if new_start == old_start:
        return "same_start_shorter" if new_end < old_end else "same_start_longer"
    if new_end == old_end:
        return "same_end_shorter" if new_start > old_start else "same_end_longer"
    if new_start < old_start and new_end > old_end:
        return "contains"
    if new_start > old_start and new_end < old_end:
        return "inside"
    return "overlap_left" if new_start < old_start else "overlap_right"

def enumerate_histories(endpoints, length, max_segments, holes_bound,
                       node_cap, emit_cap, stats, deadline=None):
    """Enumerate ordered interval histories at increasing exact packet budgets.

    Logical pruning: too many holes, or not enough packets left to complete TLS.
    Resource cutoffs: node_cap, emit_cap at larger budgets, and the deadline.
    A resource cutoff makes that budget incomplete; it is recorded in stats.
    """
    # Counts 1..3 retain the original uncapped geometry enumeration.
    # Larger counts stop at emit_cap; every count still obeys time/node limits.
    intervals = [(a, b) for i, a in enumerate(endpoints) for b in endpoints[i + 1:]]
    complete_mask = (1 << length) - 1
    interval_masks = {
        (a, b): ((1 << (b - a)) - 1) << a for a, b in intervals
    }

    for budget in range(1, max_segments + 1):
        nodes = 0
        emitted = 0
        cutoff = None
        history = []

        # Keep a deterministic successor order. Rotate the priority at larger
        # budgets so a capped search does not always begin with the same cases.
        def order_key(interval):
            a, b = interval
            rotation = 0
            if budget > 3:
                rotation = (a + b + budget) % 7
            return ((a == 0, rotation), interval)

        ordered_intervals = sorted(intervals, key=order_key)

        def backtrack(coverage_mask):
            nonlocal nodes, emitted, cutoff
            if cutoff is not None:
                return
            nodes += 1
            if deadline is not None and time.perf_counter() > deadline:
                cutoff = "time_limit"
                return
            if nodes > node_cap:
                cutoff = "node_limit"
                return

            packets_left = budget - len(history)
            # A missing byte requires at least one additional data packet.
            # This deliberately conservative lower bound never overestimates.
            completion_lower_bound = 0 if coverage_mask == complete_mask else 1
            if completion_lower_bound > packets_left:
                stats["completion_lower_bound_prunes"] += 1
                return

            if packets_left == 0:
                if coverage_mask == complete_mask:
                    emitted += 1
                    yield tuple(history)
                    if emitted >= emit_cap and budget > 3:
                        cutoff = "geometry_limit"
                return

            for interval in ordered_intervals:
                history.append(interval)                 # Apply the choice.
                state = geometry_state(history, length)
                if state["hole_count"] <= holes_bound:
                    yield from backtrack(coverage_mask | interval_masks[interval])
                else:
                    stats["hole_bound_prunes"] += 1
                # The child received a new integer mask; only the list needs undoing.
                history.pop()                            # Undo the choice.
                if cutoff is not None:
                    break

        yield from backtrack(0)
        stats["budgets"].append({
            "data_packet_budget": budget,
            "nodes": nodes,
            "complete_geometries": emitted,
            "cutoff": cutoff,
            "exhaustive": cutoff is None,
        })
        print(f"budget={budget}: nodes={nodes:,} geometries={emitted:,} cutoff={cutoff}",
              flush=True)

def payload_assignments(geometry):
    """Return alternating and single-template-flip assignments, at most 2+2*k.

    T means a slice of the target template; B means a slice of the benign one.
    This is a bounded sample, not all 2**k assignments for k packets.
    """
    packet_count = len(geometry)
    patterns = {
        tuple("T" if i % 2 == 0 else "B" for i in range(packet_count)),
        tuple("B" if i % 2 == 0 else "T" for i in range(packet_count)),
    }
    for changed_packet in range(packet_count):
        patterns.add(tuple("B" if i == changed_packet else "T" for i in range(packet_count)))
        patterns.add(tuple("T" if i == changed_packet else "B" for i in range(packet_count)))
    return sorted(patterns)

def execution_contract(segments, length, mss, receive_window):
    """Check this profile's delivery constraints and describe future execution."""
    assert 0 < length <= receive_window
    for segment in segments:
        assert 0 <= segment["start"] < segment["end"] <= length
        assert segment["end"] - segment["start"] <= mss
        # Every application segment either expires first or has an invalid checksum.
        assert segment["visibility"] == "ttl" or segment["checksum"] == "invalid"
    return {
        "genuine_handshake_required": True,
        "server_isn_must_be_learned": True,
        "seq_binding": "(genuine_client_isn + 1 + start) modulo 2^32",
        "ack_binding": "(genuine_server_isn + 1) modulo 2^32",
        "server_data_frontier": 0,
        "observed_server_data_acks": 0,
        "server_tls_reply_expected": False,
        "server_state_during_trial": "TCP_ESTABLISHED",
        "cleanup": "full-TTL valid-checksum RST|ACK at genuine client_isn+1, ACK genuine server_isn+1; verify actual state",
        "not_run": True,
    }

def summarize_bundle(programs, title, ident):
    """Sum the packet and execution costs of independent fresh-connection trials."""
    return {
        "id": ident,
        "title": title,
        "probe_ids": [program["id"] for program in programs],
        "data_packets": sum(program["data_packets"] for program in programs),
        "connections": len(programs),
        "cost": sum(program["cost"] for program in programs),
        "execution_packets": sum(program["execution_packets"] for program in programs),
    }

def structural_features(probe):
    """Features used for diversity: geometry tags, packet class, size and holes."""
    return set(probe["tags"]) | {
        f"family:{probe['family']}",
        f"data_packets:{probe['data_packets']}",
        f"holes:{probe['max_holes']}",
    }

def select_diverse(pool, keep):
    """Select up to 'keep' unique programs with varied geometry and packet classes.

    This is coverage-oriented retention, not Dijkstra or k-shortest-path search.
    A signature prevents the same program from being retained twice.
    """
    selected = []
    selected_signatures = set()

    def take(probe):
        signature = probe["identity_sha256"]
        if signature not in selected_signatures and len(selected) < keep:
            selected_signatures.add(signature)
            selected.append(probe)

    # First keep hand-written examples and named geometry fixtures.
    for probe in pool:
        if probe["source"] != "backtracking":
            take(probe)

    # The fixed default keeps up to 20 representatives per group.
    # Then reserve representatives from each family/packet-count/hole-count stratum.
    strata = defaultdict(list)
    for probe in pool:
        key = (probe["family"], probe["data_packets"], probe["max_holes"])
        strata[key].append(probe)
    for key in sorted(strata):
        ordered = sorted(strata[key], key=lambda p: p["identity_sha256"])
        for probe in ordered[:20]:
            take(probe)

    # Finally take one entry per structural tag group per round.
    groups = defaultdict(list)
    for probe in pool:
        for tag in probe["tags"] or ["plain"]:
            groups[(probe["family"], probe["data_packets"], tag)].append(probe)
    for group in groups.values():
        group.sort(key=lambda p: (p["cost"], p["identity_sha256"]))

    round_number = 0
    while len(selected) < min(keep, len(pool)):
        any_entries_left = False
        for key in sorted(groups):
            if round_number < len(groups[key]):
                any_entries_left = True
                take(groups[key][round_number])
        if not any_entries_left:
            break
        round_number += 1
    return selected

def coverage_bundle(probes, title, ident, permitted=None, max_connections=None):
    """Choose a small collection of fresh-connection programs; not an optimum."""
    if max_connections is None:
        max_connections = 6
    candidates = [p for p in probes if permitted is None or permitted(p)]
    chosen = []
    covered = set()
    while candidates and len(chosen) < max_connections:
        def score(probe):
            new_features = structural_features(probe) - covered
            return (len(new_features) / probe["execution_packets"],
                    -probe["cost"], probe["id"])

        best = max(candidates, key=score)
        new_features = structural_features(best) - covered
        if not new_features:
            break
        chosen.append(best)
        covered.update(new_features)
        candidates.remove(best)
    result = summarize_bundle(chosen, title, ident)
    result["selection"] = "Greedy new structural features per nominal execution cost; no optimality claim."
    return result

def independent_geometry(intervals, length):
    """Check coverage with a set of byte positions, independently of bit masks."""
    seen = {position for start, end in intervals for position in range(start, end)}
    holes = []
    right = max(seen) + 1 if seen else 0
    position = 0
    while position < right:
        if position in seen:
            position += 1
            continue
        start = position
        while position < right and position not in seen:
            position += 1
        holes.append([start, position])
    frontier = 0
    while frontier in seen:
        frontier += 1
    return holes, frontier, len(seen) == length

class Cursor:
    """Read a bounded byte buffer while checking each TLS length field."""

    def __init__(self, data):
        self.data = data
        self.p = 0

    def take(self, count):
        assert count >= 0 and self.p + count <= len(self.data)
        result = self.data[self.p:self.p + count]
        self.p += count
        return result

    def integer(self, count):
        return int.from_bytes(self.take(count), "big")

    def vector(self, length_bytes):
        return self.take(self.integer(length_bytes))

    def exhausted(self):
        assert self.p == len(self.data)

def inspect_tls(raw):
    """Parse every nested TLS length independently of the synthesizer."""
    r = Cursor(raw)
    assert r.integer(1) == 22
    version = r.take(2)
    assert version in [b'\x03\x01', b'\x03\x03']
    record = r.vector(2)
    r.exhausted()
    hs = Cursor(record)
    assert hs.integer(1) == 1
    body = hs.vector(3)
    hs.exhausted()
    hello = Cursor(body)
    assert hello.take(2) == b'\x03\x03'
    assert len(hello.take(32)) == 32
    assert len(hello.vector(1)) <= 32
    ciphers = hello.vector(2)
    assert ciphers and len(ciphers) % 2 == 0
    assert hello.vector(1) == b'\x00'
    extension_data = hello.vector(2)
    hello.exhausted()
    ext = Cursor(extension_data)
    host = None
    extension_types = []
    while ext.p < len(extension_data):
        typ = ext.integer(2)
        extension_types.append(typ)
        payload = ext.vector(2)
        if typ == 21:
            assert not any(payload)  # RFC 7685 padding.
        if typ == 0:
            payload_cursor = Cursor(payload)
            names = Cursor(payload_cursor.vector(2))
            payload_cursor.exhausted()
            assert names.integer(1) == 0
            hostname = names.vector(2)
            names.exhausted()
            assert host is None
            host = hostname.decode('ascii')
            for label in host.split('.'):
                assert 0 < len(label) <= 63
                assert label[0].isalnum() and label[-1].isalnum()
                assert all(ch.isalnum() or ch == '-' for ch in label)
    ext.exhausted()
    assert len(extension_types) == len(set(extension_types))
    assert host is not None
    # Structural offset: SNI is the first extension in this emitted template.
    prefix = (5 + 4 + 2 + 32 + 1 + 2 + len(ciphers) + 1 + 1
              + 2 + 4 + 2 + 1 + 2)
    assert raw[prefix:prefix+len(host)] == host.encode('ascii')
    return prefix, len(host), host

def regression_checks():
    """Compare backtracking against exhaustive enumeration on a tiny domain."""
    assert geometry_state([(0, 2)], 10)["holes"] == []
    assert geometry_state([(3, 5), (7, 9)], 10)["holes"] == [[0, 3], [5, 7]]
    endpoints = [0, 1, 2, 3]
    choices = list(itertools.combinations(endpoints, 2))
    expected = set()
    for budget in range(1, 4):
        for history in itertools.product(choices, repeat=budget):
            prefixes_allowed = all(
                len(independent_geometry(history[:i + 1], 3)[0]) <= 1
                for i in range(budget)
            )
            if prefixes_allowed and independent_geometry(history, 3)[2]:
                expected.add(history)
    stats = {
        "completion_lower_bound_prunes": 0,
        "hole_bound_prunes": 0,
        "budgets": [],
    }
    with contextlib.redirect_stdout(io.StringIO()):
        found = list(enumerate_histories(endpoints, 3, 3, 1, 100_000, 100_000, stats))
    assert len(found) == len(set(found))
    assert set(found) == expected
    assert all(row["exhaustive"] for row in stats["budgets"])
    return {
        "future_suffix_not_a_hole": True,
        "small_domain_bruteforce_match": True,
        "small_domain_complete_geometries": len(found),
    }

def built_in_geometry_cases():
    """Nineteen descriptive local fixtures, not verified Figure 4 A–T labels.

    Coordinates are reference sixteenths of the SNI span. For a prefix,
    its first zero maps to stream zero so TLS framing is included.
    """
    # (name, ordered intervals, description, number of prefix intervals)
    examples = (
        (
            'gap_complete',
            [[0, 2], [6, 8], [2, 6]],
            'Close leading hole exactly',
            1,
        ),
        (
            'gap_prefix',
            [[0, 2], [6, 8], [2, 4]],
            'Narrow leading hole from beginning',
            1,
        ),
        (
            'gap_suffix',
            [[0, 2], [6, 8], [4, 6]],
            'Narrow leading hole from end',
            1,
        ),
        (
            'gap_middle',
            [[0, 2], [8, 10], [4, 6]],
            'Split one hole into two',
            1,
        ),
        (
            'left_partial_overlap',
            [[4, 8], [2, 6]],
            'Incoming starts left and ends inside buffered interval',
            0,
        ),
        (
            'right_partial_overlap',
            [[2, 6], [4, 8]],
            'Incoming starts inside and ends right of buffered interval',
            0,
        ),
        (
            'incoming_contained',
            [[2, 8], [4, 6]],
            'Incoming strictly contained in buffered interval',
            0,
        ),
        (
            'incoming_contains',
            [[4, 6], [2, 8]],
            'Incoming strictly contains buffered interval; two valid pieces after removing overlap',
            0,
        ),
        (
            'duplicate',
            [[2, 6], [2, 6]],
            'Equal interval duplicate',
            0,
        ),
        (
            'equal_start_shorter',
            [[2, 8], [2, 6]],
            'Equal start and shorter incoming',
            0,
        ),
        (
            'equal_start_longer',
            [[2, 6], [2, 8]],
            'Equal start and longer incoming',
            0,
        ),
        (
            'equal_end_shorter',
            [[2, 8], [4, 8]],
            'Equal end and shorter incoming',
            0,
        ),
        (
            'equal_end_longer',
            [[4, 8], [2, 8]],
            'Equal end and longer incoming',
            0,
        ),
        (
            'adjacent_before',
            [[4, 8], [2, 4]],
            'Incoming touches buffered interval from left',
            0,
        ),
        (
            'adjacent_after',
            [[2, 6], [6, 8]],
            'Incoming touches buffered interval from right',
            0,
        ),
        (
            'multi_region_bridge',
            [[2, 4], [6, 8], [3, 7]],
            'Incoming overlaps both buffered regions and closes intervening hole',
            0,
        ),
        (
            'multi_region_span',
            [[2, 4], [6, 8], [1, 9]],
            'Incoming contains both buffered regions; three pieces remain after overlap removal',
            0,
        ),
        (
            'after_inspection',
            [[0, 7], [3, 6]],
            'Conflict wholly below an irreversible inspection frontier',
            1,
        ),
        (
            'cross_frontier',
            [[0, 4], [6, 8], [2, 7]],
            'Conflict crosses inspected prefix, leading gap, buffered interval',
            1,
        ),
    )
    cases = {}
    for name, geometry, description, prefixes in examples:
        cases[name] = {
            "geometry": geometry,
            "relative_to_sni": True,
            "description": description,
            "forwarded_prefix_count": prefixes,
            "local_test_step": len(geometry),
            "map_initial_forwarded_zero_to_stream_start": bool(prefixes),
            "source_letter": None,
            "source_mapping_verified": False,
        }
    return {
        "cases": cases,
        "letter_mapping_status": "unverified_visual_unavailable",
        "verified_categories": {
            'requires_overlap_normalization': ['A', 'B', 'C', 'D', 'E', 'F', 'J', 'K', 'O', 'P', 'Q', 'R'],
            'multiple_valid_pieces_after_overlap_removal': ['F', 'K', 'P'],
            'post_normalization_geometries': ['G', 'H', 'I', 'L', 'M', 'N', 'S', 'T'],
            'in_order_analyzed': ['G', 'H', 'I'],
            'hole_filled_and_buffer_released': ['I'],
            'forwarded_and_buffered': ['L', 'N', 'S'],
            'dropped_by_authors_one_hole_design': ['M', 'T'],
        },
    }

# 4. SYMBOLIC HISTORY CONSTRUCTION AND PAYLOAD ASSIGNMENT.
def geometry_allowed(history, length):
    """A history is usable only if every prefix obeys the geometric constraints."""
    return (0 < len(history) <= MAX_DATA_PACKETS
            and all(0 <= start < end <= length for start, end in history)
            and all(geometry_state(history[:i + 1], length)["hole_count"] <= MAX_HOLES
                    for i in range(len(history))))


def complete_symbolic_history(history, layout):
    """Add every missing framing/gap interval explicitly; never hide a packet."""
    concrete = resolve_history(history, layout)
    if not geometry_allowed(concrete, layout["record_length"]):
        return None
    missing = list(geometry_state(concrete, layout["record_length"])["holes"])
    right = max(end for _, end in concrete)
    if right < layout["record_length"]:
        missing.append([right, layout["record_length"]])
    completed = tuple(history) + symbolize_history(missing, layout)
    concrete = resolve_history(completed, layout)
    if not geometry_allowed(concrete, layout["record_length"]):
        return None
    if not geometry_state(concrete, layout["record_length"])["complete"]:
        return None
    return completed


def geometry_tags(history, layout):
    """Structural tags only; no DPI policy or censorship outcome is simulated."""
    tags = set()
    earlier = []
    maximum_holes = 0
    for start, end in history:
        previous = geometry_state(earlier, layout["record_length"])
        overlaps = any(max(start, a) < min(end, b) for a, b in earlier)
        if start < previous["frontier"] and overlaps:
            tags.add("after_contiguous_prefix" if end <= previous["frontier"]
                     else "cross_contiguous_prefix")
        for interval in earlier:
            tags.add(pair_relation(interval, (start, end)))
        if sum(max(start, a) < min(end, b) for a, b in previous["coverage"]) >= 2:
            tags.add("spans_multiple_regions")
        earlier.append((start, end))
        maximum_holes = max(maximum_holes,
                            geometry_state(earlier, layout["record_length"])["hole_count"])
    if maximum_holes == 2:
        tags.add("two_holes")
    if history[0][0] > 0:
        tags.add("leading_gap")
    # Use actual differing positions, never assumed fourth/fifth hostname letters.
    differing = layout["sni_differing_positions"]
    if len(differing) >= 2:
        first, second = differing[0], differing[-1]
        first_only = any(a <= first < b and not a <= second < b for a, b in history)
        second_only = any(a <= second < b and not a <= first < b for a, b in history)
        if first_only and second_only:
            tags.add("independent_sni_regions")
    return tags, maximum_holes


def make_probe(history, assignment, family, templates, layout,
               source="backtracking", cases=(), title=None):
    """Store symbolic intervals; resolve them internally to slice real TLS bytes.

    One symbol resolves to ONE shared stream offset, regardless of packet source.
    Per-template remapping of the same symbol would change the TCP overlap test.
    """
    concrete = resolve_history(history, layout)
    assert geometry_allowed(concrete, layout["record_length"])
    assert len(history) == len(assignment)
    assert geometry_state(concrete, layout["record_length"])["complete"]
    segments = []
    packet_bytes = []
    for (start_symbol, end_symbol), (start, end), variant in zip(history, concrete, assignment):
        template = templates[variant]
        record = template["record"]
        start_symbol = relative_symbol(start, layout)
        end_symbol = relative_symbol(end, layout)
        layout["bindings"][start_symbol] = start
        layout["bindings"][end_symbol] = end
        layout["definitions"].setdefault(start_symbol, "SNI {:+d} byte(s)".format(start - layout["bindings"]["SNI"]))
        layout["definitions"].setdefault(end_symbol, "SNI {:+d} byte(s)".format(end - layout["bindings"]["SNI"]))
        invalid = (family == "full_bad_checksum"
                   or family == "ttl_bad_checksum" and variant == "B")
        host_start = max(start, template["sni_start"])
        host_end = min(end, template["sni_end"])
        hostname_slice = record[host_start:host_end].decode("ascii") if host_start < host_end else ""
        payload = record[start:end]
        start_annotation = describe_sni_cut(start_symbol, layout)
        end_annotation = describe_sni_cut(end_symbol, layout)
        packet_bytes.append(payload)
        segments.append({
            "start": start_symbol, "end": end_symbol,
            "start_region": start_annotation["compact"],
            "end_region": end_annotation["compact"],
            "start_label": start_annotation["label"],
            "end_label": end_annotation["label"],
            "interval": f"[{start_symbol}, {end_symbol})",
            "variant": variant,
            "visibility": "full" if family == "full_bad_checksum" else "ttl",
            "checksum": "invalid" if invalid else "valid",
            "payload_hex": payload.hex(), "payload_bytes": end - start,
            "hostname_slice": hostname_slice,
            "seq_expression": f"CLIENT_ISN+1+{start_symbol}",
            "ack_expression": "SERVER_ISN+1",
        })
    if family == "ttl_bad_checksum" and not any(s["checksum"] == "invalid" for s in segments):
        segments[0]["checksum"] = "invalid"

    tags, maximum_holes = geometry_tags(concrete, layout)
    conflicts = set()
    for index, (start, end) in enumerate(concrete):
        for previous_index, (a, b) in enumerate(concrete[:index]):
            for position in range(max(start, a), min(end, b)):
                if packet_bytes[index][position - start] != packet_bytes[previous_index][position - a]:
                    conflicts.add(position)
    if conflicts:
        tags.add("conflicting_bytes")
    ordered_conflicts = sorted(conflicts)
    if any(b - a > 1 for a, b in zip(ordered_conflicts, ordered_conflicts[1:])):
        tags.add("separated_conflict_regions")
    common_host_end = min(t["sni_end"] for t in templates.values())
    host_start = templates["T"]["sni_start"]
    if any(not host_start <= position < common_host_end for position in conflicts):
        tags.add("conflict_outside_common_hostname_field")

    # Hash the resolved packet description, so symbolic aliases are deduplicated.
    identity = [
        {"start": a, "end": b, "variant": s["variant"],
         "visibility": s["visibility"], "checksum": s["checksum"],
         "payload_hex": s["payload_hex"]}
        for (a, b), s in zip(concrete, segments)
    ]
    cost = len(segments) + 4  # Three handshake packets plus one client reset.
    target_bytes = templates["T"]["hostname"].encode("ascii")
    numeric_segments = [dict(s, start=a, end=b) for (a, b), s in zip(concrete, segments)]
    return {
        "id": "", "title": title or f"{len(segments)} segments · symbolic interval history",
        "family": family, "source": source, "tags": sorted(tags), "dp_cases": list(cases),
        "max_holes": maximum_holes, "data_packets": len(segments),
        "cost": cost, "execution_packets": 3 * REPETITIONS_PER_TRIAL * cost,
        "control_connections_per_repetition": 3, "repetitions": REPETITIONS_PER_TRIAL,
        "segments": segments, "observations": None, "measurement_status": "not_run",
        "target_hostname": templates["T"]["hostname"],
        "benign_hostname": templates["B"]["hostname"],
        "individual_packet_contains_full_target": any(target_bytes in payload for payload in packet_bytes),
        "conflicting_byte_symbols": [symbol_for_position(p, layout) for p in ordered_conflicts],
        "transport": execution_contract(numeric_segments, layout["record_length"],
                                        MAX_TCP_PAYLOAD_BYTES, 65_535),
        "identity_sha256": hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest(),
    }


def symbol_for_position(position, layout):
    """Label a conflicting byte relative to SNI, including preceding TLS fields."""
    offset = position - layout["bindings"]["SNI"]
    return "SNI" if offset == 0 else f"SNI+{offset}" if offset > 0 else f"SNI{offset}"


def fixture_history(case, layout):
    """Scale reference geometry fractions to this pair's actual SNI span.

    If a short hostname collapses distinct reference positions, skip the fixture
    rather than claiming that a changed relationship covers the original case.
    """
    points = sorted({point for interval in case["geometry"] for point in interval})
    mapped = [layout["bindings"][fractional_symbol(point, layout["sni_length"])] for point in points]
    if len(set(mapped)) != len(mapped):
        return None, "Distinct fixture positions coincide for this SNI span."
    history = []
    for index, (a, b) in enumerate(case["geometry"]):
        start = "TLS_START" if (index == 0 and a == 0
                                and case["map_initial_forwarded_zero_to_stream_start"]) else fractional_symbol(a, layout["sni_length"])
        history.append((start, fractional_symbol(b, layout["sni_length"])))
    completed = complete_symbolic_history(tuple(history), layout)
    if completed is None:
        return None, "This embedded fixture exceeds the packet/hole bounds."
    return completed, None


# 5. BACKTRACKING PIPELINE. The numerical coverage engine is fed resolved symbols.
def generate_results():
    validate_parameters()
    started = time.perf_counter()
    templates = build_template_pair()
    layout = build_symbolic_layout(templates)
    families = ("ttl_valid", "full_bad_checksum", "ttl_bad_checksum")
    stats = {
        "budgets": [], "completion_lower_bound_prunes": 0, "hole_bound_prunes": 0,
        "histories_seen": 0, "assignments_synthesized": 0,
        "duplicate_candidates_suppressed": 0,
    }
    pool = []
    by_signature = {}

    def retain(probe):
        signature = probe["identity_sha256"]
        if signature in by_signature:
            stats["duplicate_candidates_suppressed"] += 1
            existing = by_signature[signature]
            existing["dp_cases"] = sorted(set(existing["dp_cases"] + probe["dp_cases"]))
            return
        by_signature[signature] = probe
        pool.append(probe)

    # Symbolic versions of the supplied X/Y/G example, with explicit framing.
    x = (fractional_symbol(2, layout["sni_length"]),
         fractional_symbol(6, layout["sni_length"]))
    y = (fractional_symbol(4, layout["sni_length"]), "TLS_END")
    gap = ("TLS_START", fractional_symbol(2, layout["sni_length"]))
    examples = (
        ((x, y, gap), ("T", "B", "T"), "A: X → Y → G", "pdf_page4"),
        ((y, x, gap), ("B", "T", "T"), "B: Y → X → G", "pdf_page4"),
        ((("TLS_START", "TLS_END"),), ("T",), "Unsplit target template", "coverage_seed"),
        ((("TLS_START", "SNI_DIFF_END"), ("SNI_DIFF_START", "TLS_END")),
         ("T", "B"), "Overlap across differing hostname positions", "coverage_seed"),
        ((("SNI_DIFF_START", "TLS_END"), ("TLS_START", "SNI_DIFF_END")),
         ("B", "T"), "Same overlap in reversed packet order", "coverage_seed"),
    )
    for history, assignment, title, source in examples:
        concrete = resolve_history(history, layout)
        if geometry_allowed(concrete, layout["record_length"]):
            if not geometry_state(concrete, layout["record_length"])["complete"]:
                continue
            for family in families:
                retain(make_probe(history, assignment, family, templates, layout,
                                  source=source, title=title))

    case_info = built_in_geometry_cases()
    case_records = {}
    for label, case in case_info["cases"].items():
        history, reason = fixture_history(case, layout)
        case_records[label] = {
            "description": case["description"], "applicable": history is not None,
            "skip_reason": reason, "symbolic_geometry": list(history or []),
            "source_mapping_verified": False,
        }
        if history is not None:
            for assignment in payload_assignments(history)[:4]:
                retain(make_probe(history, assignment, "ttl_valid", templates, layout,
                                  source="geometry_fixture", cases=[label],
                                  title=f"Geometry: {label.replace('_', ' ')}"))

    numeric_histories = enumerate_histories(
        layout["search_offsets"], layout["record_length"], MAX_DATA_PACKETS, MAX_HOLES,
        MAX_SEARCH_NODES, MAX_GEOMETRIES_PER_LARGE_BUDGET, stats,
        deadline=started + SEARCH_SECONDS,
    )
    for concrete in numeric_histories:
        history = symbolize_history(concrete, layout)
        stats["histories_seen"] += 1
        for assignment in payload_assignments(history):
            stats["assignments_synthesized"] += 1
            retain(make_probe(history, assignment, "ttl_valid", templates, layout))

    # Keep the previous bounded parent-sampling policy for checksum extensions.
    parents = select_diverse(pool, max(PROBES_TO_KEEP * 2, 2_000))
    for parent in parents[:450]:
        if parent["family"] != "ttl_valid":
            continue
        history = tuple((s["start"], s["end"]) for s in parent["segments"])
        assignment = tuple(s["variant"] for s in parent["segments"])
        for family in families[1:]:
            retain(make_probe(history, assignment, family, templates, layout))

    probes = select_diverse(pool, PROBES_TO_KEEP)
    for index, probe in enumerate(probes, 1):
        probe["id"] = f"S{index:04d}"
    demonstration = [p for p in probes if p["source"] == "pdf_page4" and p["family"] == "ttl_valid"]
    bundles = [
        summarize_bundle(demonstration, "Two-connection symbolic example", "pdf_page4"),
        coverage_bundle(probes, "Coverage bundle across packet families", "coverage_suite"),
        coverage_bundle(probes, "TTL-only measurement bundle", "default_family",
                        lambda p: p["family"] == "ttl_valid"),
        coverage_bundle(probes, "Bundle with split target SNI", "segmented_sni",
                        lambda p: p["family"] == "ttl_valid"
                        and not p["individual_packet_contains_full_target"], max_connections=2),
    ]
    for label, case in case_records.items():
        case["probe_ids"] = [p["id"] for p in probes if label in p["dp_cases"]]
    coverage = {
        "cases": case_records, "tags": dict(Counter(tag for p in probes for tag in p["tags"])),
        "letter_mapping_status": "unverified",
        "provenance": "Descriptive geometry fixtures; no audited Figure 4 A–T mapping. Short-span degeneracies are skipped.",
    }
    stats.update({
        "elapsed_seconds": round(time.perf_counter() - started, 3),
        "candidate_pool": len(pool), "retained": len(probes),
        "globally_exhaustive": all(row["exhaustive"] for row in stats["budgets"]),
        "exhaustiveness_domain": "Configured shared symbolic endpoint set and packet/hole bounds; geometry only.",
        "payload_synthesis": "Alternating and single-template-flip patterns; at most 2+2*k before duplicates.",
        "selection": "Deterministic structural diversity; not globally shortest or optimal.",
    })
    return make_result_document(templates, layout, stats, probes, bundles, coverage)


# 6. METADATA. Bindings and independently valid templates are recorded once.
def make_result_document(templates, layout, stats, probes, bundles, coverage):
    target, benign = templates["T"], templates["B"]
    unequal = target["sni_length"] != benign["sni_length"]
    positions = layout["bindings"]
    public_records = {
        key: {"hostname": t["hostname"], "sni_start": t["sni_start"],
              "sni_length": t["sni_length"], "sni_end": t["sni_end"],
              "padding_bytes": t["padding_bytes"], "record_hex": t["record"].hex()}
        for key, t in templates.items()
    }
    profile_note = (
        "Unequal hostname lengths: SNI length fields, post-SNI framing and padding also differ. "
        "Both complete controls are valid, but a mixed reconstruction may be malformed TLS. "
        "These probes are not restricted to hostname-letter ambiguity."
        if unequal else
        "Equal hostname lengths: any template differences are confined to the hostname field."
    )
    return {
        "schema_version": "sni-byte-offsets-v1",
        "meta": {
            "config": {
                "target": TARGET_HOSTNAME, "benign": BENIGN_HOSTNAME,
                "keep": PROBES_TO_KEEP, "max_segments": MAX_DATA_PACKETS, "max_holes": MAX_HOLES,
                "seconds": SEARCH_SECONDS, "node_cap": MAX_SEARCH_NODES,
                "geometry_cap": MAX_GEOMETRIES_PER_LARGE_BUDGET,
                "all_hostname_cuts": SEARCH_EVERY_SNI_BYTE, "repeats": REPETITIONS_PER_TRIAL,
                "mss": MAX_TCP_PAYLOAD_BYTES, "overhead": 4, "receive_window": 65_535,
                "complete_budgets_through": 3,
                "fixed_sampling": {"fixture_assignments": 4, "stratum_representatives": 20,
                                   "checksum_parent_limit": 450, "parent_pool_minimum": 2_000,
                                   "parent_pool_multiplier": 2, "interval_priority_modulus": 7,
                                   "bundle_connections": 6, "split_bundle_connections": 2},
                "automatic_output_files": ["index.html", "results.json"],
            },
            "template": {
                "target": target["hostname"], "benign": benign["hostname"],
                "length": layout["record_length"], "sni_start": positions["SNI"],
                "sni_length": target["sni_length"], "target_sni_length": target["sni_length"],
                "benign_sni_length": benign["sni_length"], "span_length": layout["sni_length"],
                "endpoints": layout["search_symbols"], "bindings": {name: value for name, value in positions.items()
                             if name in ("TLS_START", "TLS_END", "SNI", "SNI_END", "TARGET_SNI_END", "BENIGN_SNI_END")
                             or name.startswith(("SNI+", "SNI-", "COMMON_", "DIFF_", "TARGET_ONLY_", "BENIGN_ONLY_"))},
                "sni_regions": layout["regions"],
                "common_region_definition": "Equal hostname bytes at the same SNI-relative positions, not shifted substring matches.",
                "symbol_definitions": {name: definition for name, definition in layout["definitions"].items()
                                       if name in ("TLS_START", "TLS_END", "SNI", "SNI_END", "TARGET_SNI_END", "BENIGN_SNI_END")
                                       or name.startswith(("SNI+", "SNI-", "COMMON_", "DIFF_", "TARGET_ONLY_", "BENIGN_ONLY_"))}, "records": public_records,
                "profile": {"different_hostname_lengths": unequal, "padding_enabled": unequal,
                            "records_have_equal_total_length": True, "note": profile_note},
                "tls_version": "TLS 1.2 ClientHello; one record, padding extension when lengths differ",
            },
            "search": stats,
            "source_notes": [
                "Backtracking segmentation extension, independent of the CPN/Dijkstra engine.",
                "RFC 6066: SNI hostname structure; RFC 7685: zero-filled ClientHello padding extension.",
                "No route calibration, real Linux replay, or real DPI measurement performed.",
            ],
        },
        "summary": {
            "probes": len(probes), "families": dict(Counter(p["family"] for p in probes)),
            "data_packet_distribution": dict(sorted(Counter(p["data_packets"] for p in probes).items())),
            "max_holes": max((p["max_holes"] for p in probes), default=0),
            "geometry_cases_applicable": sum(c["applicable"] for c in coverage["cases"].values()),
            "geometry_cases_covered": sum(bool(c["probe_ids"]) for c in coverage["cases"].values()),
            "planned_trials": len(probes) * 3 * REPETITIONS_PER_TRIAL,
            "measured_trials": 0,
        },
        "probes": probes, "bundles": bundles, "coverage": coverage, "validation": {},
        "cost_contract": {
            "formula": "C = N_data + 4*N_connections",
            "planned_execution_packets_per_probe": "3 * repetitions * (N_data + 4)",
            "trial_types": ["test", "all_target", "all_benign"],
            "status": "Nominal plan only; calibration, retransmissions, waits and actual traffic unmeasured.",
        },
        "run_quality_contract": {
            "prerequisites": ["Calibrated target/benign policy and detector", "DPI-visible/server-expiring TTL",
                              "Fresh ordinary handshake and learned real ISNs", "On-wire checksum verification"],
            "binary_observation": "Record a calibrated policy action; all actual observations are empty.",
            "not_policy_evidence": ["Linux silence", "ordinary RST", "ICMP expiry", "local timeout"],
            "controls": "Keep intervals, packet order, visibility and checksum classes; replace payload slices with T or B.",
            "unequal_length_interpretation": profile_note,
        },
    }


# 7. INDEPENDENT VALIDATION, INCLUDING BOTH MATCHED CONTROL RECONSTRUCTIONS.
def validate_plans(data):
    parameters = data["meta"]["config"]
    template = data["meta"]["template"]
    bindings = template["bindings"]
    records = {key: bytes.fromhex(record["record_hex"])
               for key, record in template["records"].items()}
    assert len(records["T"]) == len(records["B"]) == template["length"]
    for key, raw in records.items():
        start, length, hostname = inspect_tls(raw)
        saved = template["records"][key]
        assert (start, length, hostname) == (saved["sni_start"], saved["sni_length"], saved["hostname"])
        assert start == bindings["SNI"]
        assert start + length == bindings["TARGET_SNI_END" if key == "T" else "BENIGN_SNI_END"]
    assert bindings["SNI_END"] == max(bindings["TARGET_SNI_END"], bindings["BENIGN_SNI_END"])
    assert bindings["TLS_START"] == 0 and bindings["TLS_END"] == template["length"]
    if not template["profile"]["different_hostname_lengths"]:
        start, end = bindings["SNI"], bindings["SNI_END"]
        assert records["T"][:start] == records["B"][:start]
        assert records["T"][end:] == records["B"][end:]

    # Validate the hostname partition independently from the run-finding helper.
    target_name = template["records"]["T"]["hostname"]
    benign_name = template["records"]["B"]["hostname"]
    cursor = 0
    previous_kind = None
    for region in template["sni_regions"]:
        start, end = region["start_offset"], region["end_offset"]
        assert start == cursor and start < end <= max(len(target_name), len(benign_name))
        assert region["kind"] != previous_kind  # Each run is maximal.
        assert region["target_text"] == target_name[start:end]
        assert region["benign_text"] == benign_name[start:end]
        assert bindings[region["start"]] == bindings["SNI"] + start
        assert bindings[region["end"]] == bindings["SNI"] + end
        if region["kind"] == "common":
            assert end <= min(len(target_name), len(benign_name))
            assert region["target_text"] == region["benign_text"]
        elif region["kind"] == "different":
            assert end <= min(len(target_name), len(benign_name))
            assert all(a != b for a, b in zip(region["target_text"], region["benign_text"]))
        elif region["kind"] == "target_only":
            assert start >= len(benign_name) and end <= len(target_name)
        elif region["kind"] == "benign_only":
            assert start >= len(target_name) and end <= len(benign_name)
        else:
            raise AssertionError("Unknown SNI region kind")
        cursor = end
        previous_kind = region["kind"]
    assert cursor == max(len(target_name), len(benign_name))

    identifiers, signatures, by_id = set(), set(), {}
    for probe in data["probes"]:
        assert probe["id"] not in identifiers and probe["identity_sha256"] not in signatures
        identifiers.add(probe["id"])
        signatures.add(probe["identity_sha256"])
        by_id[probe["id"]] = probe
        segments = probe["segments"]
        assert len(segments) == probe["data_packets"] <= parameters["max_segments"]
        history = []
        maximum_holes = 0
        for segment in segments:
            assert isinstance(segment["start"], str) and isinstance(segment["end"], str)
            start, end = bindings[segment["start"]], bindings[segment["end"]]
            assert 0 <= start < end <= template["length"]
            assert segment["payload_bytes"] == end - start <= parameters["mss"]
            assert segment["seq_expression"] == f"CLIENT_ISN+1+{segment['start']}"
            for key in ("start", "end"):
                point = bindings[segment[key]] - bindings["SNI"]
                valid_region_labels = []
                for region in template["sni_regions"]:
                    a, b = region["start_offset"], region["end_offset"]
                    if a <= point <= b:
                        suffix = "_START" if point == a else "_END" if point == b else f"+{point-a}"
                        valid_region_labels.append(region["name"] + suffix)
                if not valid_region_labels:
                    valid_region_labels = ["TLS_PREFIX" if point < 0 else "TLS_SUFFIX"]
                assert segment[key + "_region"] in valid_region_labels
                expected_label = segment[key] + " {" + " | ".join(valid_region_labels) + "}"
                assert segment[key + "_label"] == expected_label
            assert bytes.fromhex(segment["payload_hex"]) == records[segment["variant"]][start:end]
            assert segment["visibility"] == "ttl" or segment["checksum"] == "invalid"
            if probe["family"] == "ttl_valid":
                assert segment["visibility"] == "ttl" and segment["checksum"] == "valid"
            elif probe["family"] == "full_bad_checksum":
                assert segment["visibility"] == "full" and segment["checksum"] == "invalid"
            history.append((start, end))
            holes, _, _ = independent_geometry(history, template["length"])
            maximum_holes = max(maximum_holes, len(holes))
        assert independent_geometry(history, template["length"])[2]
        assert maximum_holes == probe["max_holes"] <= parameters["max_holes"]
        assert probe["cost"] == len(segments) + 4
        assert probe["execution_packets"] == 3 * parameters["repeats"] * probe["cost"]
        assert probe["observations"] is None and probe["measurement_status"] == "not_run"
        # Each matched control uses the SAME concrete sequence coordinates.
        # Identical-template overlaps must reconstruct that entire valid template.
        for key in ("T", "B"):
            reconstructed = bytearray(template["length"])
            covered = set()
            for start, end in history:
                reconstructed[start:end] = records[key][start:end]
                covered.update(range(start, end))
            assert len(covered) == len(reconstructed)
            assert bytes(reconstructed) == records[key]
            inspect_tls(bytes(reconstructed))
    assert len(identifiers) == data["summary"]["probes"]
    for bundle in data["bundles"]:
        programs = [by_id[identifier] for identifier in bundle["probe_ids"]]
        assert len(programs) == bundle["connections"]
        assert sum(p["data_packets"] for p in programs) == bundle["data_packets"]
        assert sum(p["cost"] for p in programs) == bundle["cost"]
        assert sum(p["execution_packets"] for p in programs) == bundle["execution_packets"]
    return {
        "status": "PASS", "probes_checked": len(identifiers),
        "independent_tls_parser": True, "symbolic_bindings_and_literal_slices": True,
        "same_coordinate_all_target_and_all_benign_controls": True,
        "independent_geometry_and_costs": True, "common_region_partition_and_cut_labels": True,
        "all_observations_unmeasured": True,
        "regressions": regression_checks(),
        "limits": ["Offline structural checks only; no live Linux, route, checksum or DPI validation.",
                   "No assertion that mixed unequal-length payloads reconstruct valid TLS under any DPI policy."],
    }


# 8. TWO OUTPUT FILES. SVG, CSV and trial-plan downloads are generated in the page.
def combined_svg(data):
    families = data["summary"]["families"]
    height = 125 + 95 * len(families)
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1000 {height}" role="img" aria-label="Retained packet families">',
           '<rect width="1000" height="100%" fill="#fff"/><g font-family="Helvetica,Arial,sans-serif" fill="#183147">',
           '<text x="25" y="35" font-size="21">Symbolic TCP segmentation plans</text>',
           '<text x="25" y="60" font-size="13">Family grouping; every real DPI outcome remains unmeasured.</text>']
    for index, (family, count) in enumerate(families.items()):
        y = 100 + index * 95
        out.extend([f'<path d="M55,80 V{y + 20} H160" fill="none" stroke="#b5c3d2"/>',
                    f'<rect x="160" y="{y}" width="780" height="55" rx="8" fill="#e8edf8"/>',
                    f'<text x="180" y="{y + 23}" font-size="16">{html.escape(family)} · {count} retained programs</text>',
                    f'<text x="180" y="{y + 43}" font-size="12">Intervals use shared SNI/TLS symbols; concrete bindings are recorded once.</text>'])
    return ''.join(out) + '</g></svg>'


def render_results(data, destination):
    """All data and graphics stay embedded; no image directory is created."""
    serialized = json.dumps(data, separators=(",", ":"), ensure_ascii=True)
    serialized = serialized.replace('<', '\\u003c').replace('&', '\\u0026')
    highlight = "Use the measurement bundles to inspect small groups of symbolic packet programs."
    page = (PAGE.replace('__RESULTS_JSON__', serialized)
            .replace('__COMBINED_SVG__', combined_svg(data))
            .replace('__COMPACT_HIGHLIGHT__', html.escape(highlight)))
    destination.write_text(page, encoding="utf-8")


def main():
    print("Generating symbolic TCP segmentation plans...", flush=True)
    data = generate_results()
    data["validation"] = validate_plans(data)
    script = Path(__file__).resolve()
    data["provenance"] = {
        "command": "python3 tcp_segmentation.py", "python": platform.python_version(),
        "source_sha256": hashlib.sha256(script.read_bytes()).hexdigest(),
        "automatic_output_files": ["index.html", "results.json"],
        "real_measurements": 0,
    }
    folder = output_directory()
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "results.json").write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")
    render_results(data, folder / "index.html")
    print(f"Validation: {data['validation']['status']}", flush=True)
    print(f"Done: {len(data['probes']):,} programs; wrote only index.html and results.json", flush=True)
    print(f"Open {folder / 'index.html'}", flush=True)


# 10. EMBEDDED HTML/CSS/JAVASCRIPT. No external assets are loaded.
PAGE = r'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light dark"><title>TCP Segmentation · Research Results</title>
<script>
(() => {
  let saved;
  try { saved = localStorage.getItem('tcp-segmentation-theme'); } catch (_) {}
  const systemDark = typeof matchMedia === 'function' && matchMedia('(prefers-color-scheme: dark)').matches;
  document.documentElement.dataset.theme = saved === 'dark' || saved === 'light' ? saved : (systemDark ? 'dark' : 'light');
})();
</script>
<style>
:root{--ink:#173047;--muted:#687b8c;--line:#dce4ec;--bg:#f3f6fa;--teal:#087f8d;--purple:#7250ac;--orange:#b96c20;--white:#fff;--shadow:0 7px 25px #1a344b0a}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif}button,input,select{font:inherit}button{cursor:pointer}button:focus-visible,input:focus-visible,select:focus-visible{outline:3px solid #49b3be;outline-offset:2px}a{color:var(--teal)}.top{background:#132d43;color:white;padding:25px 36px 18px}.eyebrow{font-size:10px;letter-spacing:2.2px;text-transform:uppercase;color:#9bb9ca;font-weight:700}.top h1{margin:4px 0 5px;font-size:29px;letter-spacing:-.7px}.subtitle{color:#c2d0dc;max-width:1000px;margin:0;font-size:13px}.topline{display:flex;justify-content:space-between;gap:20px;align-items:center}.status{border:1px solid #6c8699;border-radius:7px;padding:7px 12px;color:#d3e6ee;font-size:11px;white-space:nowrap;letter-spacing:.6px}.nav{display:flex;gap:6px;margin-top:20px;flex-wrap:wrap}.nav button{background:transparent;border:0;color:#b7cad8;padding:8px 15px;border-radius:7px;font-weight:600}.nav button.active{background:#fff;color:var(--ink)}main{padding:22px 30px 40px;max-width:1800px;margin:auto}.metrics{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin-bottom:17px}.metric{padding:15px 17px;background:white;border:1px solid var(--line);border-radius:10px;box-shadow:var(--shadow)}.metric b{font-size:25px;display:block;letter-spacing:-.7px}.metric span{font-size:11px;color:var(--muted)}.notice{background:#edf0fa;border:1px solid #d8dff0;border-left:4px solid var(--purple);border-radius:6px;padding:11px 15px;color:#485573;font-size:12px;margin:0 0 18px}.notice strong{color:#40345c}.workspace{display:grid;grid-template-columns:330px minmax(0,1fr);gap:17px;align-items:start}.panel{background:#fff;border:1px solid var(--line);border-radius:11px;box-shadow:var(--shadow);overflow:hidden}.sidebar{position:sticky;top:14px}.panelhead{padding:15px 18px;border-bottom:1px solid var(--line)}.panelhead h2{margin:0;font-size:16px}.filters{padding:14px 15px;background:#fbfcfd;border-bottom:1px solid var(--line)}.filters input,.filters select{border:1px solid #ccd8e2;border-radius:6px;padding:8px;background:white;width:100%;color:var(--ink)}.filterrow{display:flex;gap:6px;margin-top:7px}.filterrow select{min-width:0;font-size:11px;padding:7px 5px}.filterlabel{font-size:10px;color:var(--muted);display:block;margin:7px 0 3px}.listmeta{display:flex;justify-content:space-between;color:var(--muted);font-size:11px;padding:10px 15px}.probelist{height:560px;overflow:auto;padding:0 7px}.probeitem{display:block;width:100%;text-align:left;border:0;border-radius:7px;padding:11px 10px;background:white;color:var(--ink);margin-bottom:3px;border-left:3px solid transparent}.probeitem:hover{background:#f1f6f8}.probeitem.selected{background:#eaf4f5;border-left-color:var(--teal)}.probeitem .id{font-size:10px;color:var(--teal);font-weight:750;margin-right:7px}.probeitem .title{display:block;font-size:12px;font-weight:650;margin:3px 0}.probeitem .meta{font-size:10px;color:var(--muted)}.listfooter{border-top:1px solid var(--line);padding:10px;display:flex;justify-content:space-between;align-items:center;font-size:11px;color:var(--muted)}.smallbtn{background:#fff;border:1px solid #cfd9e3;border-radius:6px;color:var(--ink);padding:5px 9px}.smallbtn:hover{background:#f2f6fa}.detail{min-width:0}.detailhead{padding:23px 25px 17px;border-bottom:1px solid var(--line)}.detailhead h2{font-size:23px;line-height:1.3;margin:5px 0 10px;letter-spacing:-.4px}.pills{display:flex;gap:5px;flex-wrap:wrap}.pill{background:#edf4f6;border:1px solid #dfebef;border-radius:5px;font-size:10px;padding:3px 7px;color:#416274}.pill.purple{background:#f1edf8;border-color:#e3d9f0;color:#7855a5}.pill.orange{background:#fcf0e3;border-color:#f2dfc8;color:#a26425}.detailstats{display:flex;gap:23px;margin-top:17px;flex-wrap:wrap}.detailstats b{display:block;font-size:18px}.detailstats span{font-size:10px;color:var(--muted)}.section{padding:20px 25px;border-bottom:1px solid var(--line)}.section h3{font-size:14px;margin:0 0 11px}.section p{font-size:12px;color:var(--muted);margin:6px 0}.section:last-child{border:0}.flex{display:flex;justify-content:space-between;gap:15px;align-items:center}.caption{font-size:11px!important;color:var(--muted);margin-top:7px!important}.diagram{width:100%;overflow:auto}.diagram svg{display:block;width:100%;min-width:630px;height:auto}.legend{display:flex;gap:17px;flex-wrap:wrap;font-size:10px;color:var(--muted);margin:0 0 12px}.dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:4px}.tablewrap{overflow:auto;max-width:100%}table{width:100%;border-collapse:collapse;font-size:11px;text-align:left}th{color:#63778d;font-size:10px;text-transform:uppercase;letter-spacing:.3px;background:#f4f7fa;padding:8px 10px;border-bottom:1px solid var(--line);white-space:nowrap}td{padding:8px 10px;border-bottom:1px solid #edf1f5;vertical-align:top}tr:last-child td{border-bottom:0}.mono,code{font-family:ui-monospace,SFMono-Regular,Consolas,monospace}details{border:1px solid var(--line);padding:10px 12px;border-radius:7px;margin-top:9px;font-size:12px}summary{cursor:pointer;font-weight:600;color:#526b80}pre{white-space:pre-wrap;word-break:break-word;color:#4d6274;background:#f5f7fa;padding:12px;border-radius:6px;font-size:11px;max-height:420px;overflow:auto}.hide{display:none!important}.contentpage{display:grid;gap:16px}.contentpage .section{border:0}.gridtwo{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}.statbox{padding:12px 14px;background:#f4f7fa;border-radius:7px}.statbox b{display:block;font-size:20px}.statbox span{font-size:11px;color:var(--muted)}.casegrid{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:10px}.case{padding:13px;border:1px solid var(--line);border-radius:8px}.case .letter{font-size:22px;font-weight:700}.case p{font-size:11px;margin:3px 0}.case button{margin-top:7px;font-size:10px}.callout{padding:13px 15px;background:#f5f7fa;border-radius:7px;color:#52697b;font-size:12px;line-height:1.65}.empty{padding:35px 15px;color:var(--muted);font-size:12px;text-align:center}.footer{font-size:10px;color:#8b99a8;margin-top:18px}.muted{color:var(--muted)}@media(max-width:1000px){.workspace{grid-template-columns:270px minmax(0,1fr)}.metrics{grid-template-columns:repeat(3,1fr)}main{padding:17px}.section,.detailhead{padding:17px}.top{padding:20px}.casegrid{grid-template-columns:repeat(4,1fr)}}@media(max-width:760px){.workspace{display:block}.sidebar{position:static;margin-bottom:14px}.probelist{height:240px}.metrics{grid-template-columns:repeat(2,1fr)}.gridtwo{grid-template-columns:1fr}.casegrid{grid-template-columns:repeat(2,1fr)}.topline{display:block}.status{display:inline-block;margin-top:10px}.detailhead h2{font-size:20px}.top h1{font-size:25px}.nav button{padding:7px 10px}.diagram svg{min-width:590px}}@media print{.top,.sidebar,.nav,.metrics,.notice,.footer,button{display:none!important}.workspace{display:block}main{padding:0}.panel{box-shadow:none}.section{break-inside:avoid}.diagram svg{min-width:0}.contentpage{display:block}}
:root{color-scheme:light}
.back-button{display:inline-flex;align-items:center;min-height:34px;margin-bottom:13px;padding:5px 11px;border:1px solid #6c8699;border-radius:7px;color:#d3e6ee;text-decoration:none;font-size:12px;font-weight:600}
.back-button:hover{background:#2c4e67;color:#fff}
.back-button:focus-visible{outline:3px solid #49b3be;outline-offset:2px}
.header-actions{display:flex;flex-direction:column;align-items:flex-end;gap:10px;flex-shrink:0}
.theme-toggle{display:inline-flex;align-items:center;gap:8px;min-height:36px;padding:7px 12px;border:1px solid #6c8699;border-radius:7px;background:#213b52;color:#e4eef5;font-size:12px;font-weight:600;white-space:nowrap;transition:background-color .15s,border-color .15s}
.theme-toggle:hover{background:#2c4e67;border-color:#a2c0d3}
.theme-toggle svg{width:16px;height:16px;flex-shrink:0}
.theme-toggle .sun{display:none}
html[data-theme="dark"] .theme-toggle .sun{display:block;color:#f4c879}
html[data-theme="dark"] .theme-toggle .moon{display:none}
@media(max-width:760px){.header-actions{flex-direction:row;align-items:center;justify-content:flex-start;flex-wrap:wrap;margin-top:12px}.header-actions .status{margin-top:0}}
@media(prefers-reduced-motion:reduce){.theme-toggle{transition:none}}
@media screen{
html[data-theme="dark"]{color-scheme:dark;--ink:#e4edf6;--muted:#a3b2c3;--line:#2c3e52;--bg:#0b1220;--white:#121d2b;--teal:#63d6de;--purple:#c3a2f4;--orange:#f4bc75;--shadow:0 7px 25px #00000020}
html[data-theme="dark"] .metric,html[data-theme="dark"] .panel,html[data-theme="dark"] .probeitem{background:var(--white)}
html[data-theme="dark"] .nav button.active{background:#24374b;color:var(--ink)}
html[data-theme="dark"] .notice{background:#1d263d;border-color:#384665;border-left-color:var(--purple);color:#c1cbea}
html[data-theme="dark"] .notice strong{color:#e3d4ff}
html[data-theme="dark"] .filters{background:#162232}
html[data-theme="dark"] .filters input,html[data-theme="dark"] .filters select{background:#0e1825;border-color:#40556c;color:var(--ink)}
html[data-theme="dark"] input::placeholder{color:#94a7bb;opacity:1}
html[data-theme="dark"] .probeitem:hover,html[data-theme="dark"] .smallbtn:hover{background:#1c3040}
html[data-theme="dark"] .probeitem.selected{background:#12373e}
html[data-theme="dark"] .smallbtn{background:#192637;border-color:#40556c;color:var(--ink)}
html[data-theme="dark"] .smallbtn:disabled{opacity:.45;cursor:default}
html[data-theme="dark"] .pill{background:#16323b;border-color:#2e5260;color:#9de3e7}
html[data-theme="dark"] .pill.purple{background:#2c2242;border-color:#53406e;color:#d4b8ff}
html[data-theme="dark"] .pill.orange{background:#392b1e;border-color:#614a30;color:#f5c58c}
html[data-theme="dark"] th{background:#192637;color:#b5c7da}
html[data-theme="dark"] td{border-bottom-color:#26384a}
html[data-theme="dark"] summary{color:#bdd0e2}
html[data-theme="dark"] pre{background:#0e1825;color:#b7c9db}
html[data-theme="dark"] .statbox,html[data-theme="dark"] .callout{background:#192637}
html[data-theme="dark"] .callout{color:#b7c9db}
html[data-theme="dark"] .footer{color:#9bacc0}
html[data-theme="dark"] ::selection{background:#7356ad;color:#fff}
html[data-theme="dark"] .diagram svg rect[fill="white"],html[data-theme="dark"] .diagram svg rect[fill="#fff"],html[data-theme="dark"] .diagram svg rect[fill="#f7f9fc"]{fill:var(--white)}
html[data-theme="dark"] .diagram svg g[fill="#183147"],html[data-theme="dark"] .diagram svg text[fill="#183147"]{fill:var(--ink)}
html[data-theme="dark"] .diagram svg rect[fill="#183147"]{fill:#263e57}
html[data-theme="dark"] .diagram svg rect[fill="#e8edf8"]{fill:#24324b}
html[data-theme="dark"] .diagram svg rect[fill="#f0eaf8"]{fill:#29243e}
html[data-theme="dark"] .diagram svg [fill="#63788b"],html[data-theme="dark"] .diagram svg [fill="#63758b"],html[data-theme="dark"] .diagram svg [fill="#6c7f90"],html[data-theme="dark"] .diagram svg [fill="#6c7885"]{fill:#a9bbcf}
html[data-theme="dark"] .diagram svg [fill="#738295"]{fill:#a0b3c8}
html[data-theme="dark"] .diagram svg [stroke="#738295"]{stroke:#a0b3c8}
html[data-theme="dark"] .diagram svg [fill="#b96c20"]{fill:#f3b96f}
html[data-theme="dark"] .diagram svg [stroke="#b96c20"]{stroke:#f3b96f}
html[data-theme="dark"] .diagram svg [fill="#087f8d"]{fill:#60d6dd}
html[data-theme="dark"] .diagram svg [stroke="#087f8d"]{stroke:#60d6dd}
html[data-theme="dark"] .diagram svg [fill="#bb493c"],html[data-theme="dark"] .diagram svg [fill="#be493c"]{fill:#ff9b8f}
html[data-theme="dark"] .diagram svg [fill="#7654a8"]{fill:#c8a9f2}
html[data-theme="dark"] .byte-intervals .tls-framing{fill:#334456}
html[data-theme="dark"] .diagram svg rect[fill="#c78335"]{fill:#92550e}
html[data-theme="dark"] .diagram svg rect[fill="#2292a0"]{fill:#117286}
html[data-theme="dark"] .diagram svg [stroke="#cad6e1"],html[data-theme="dark"] .diagram svg [stroke="#dfe5ec"],html[data-theme="dark"] .diagram svg [stroke="#d7e0e8"],html[data-theme="dark"] .diagram svg [stroke="#b5c3d2"]{stroke:#3a5068}
}
</style></head><body>
<header class="top"><a class="back-button" id="back-button" href="../index.html" aria-label="Back to previous page or parent results index">← Back</a><div class="topline"><div><div class="eyebrow">Petri Net Research / TCP extension</div><h1>TCP segmentation experiments</h1><p class="subtitle">Symbolic interval histories, variable-length SNI templates, and measurement bundles. Generated with backtracking, independently of the CPN engine.</p></div><div class="header-actions"><div class="status">OFFLINE RESULTS · UNMEASURED</div><button type="button" class="theme-toggle" id="theme-toggle" aria-pressed="false" aria-label="Switch to dark mode"><svg class="moon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20.8 13.2A9 9 0 0 1 10.8 3.2a9 9 0 1 0 10 10Z"/></svg><svg class="sun" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.4 1.4m11.2 11.2L19 19M5 19l1.4-1.4M17.6 6.4L19 5"/></svg><span id="theme-label">Dark mode</span></button></div></div><nav class="nav" aria-label="Research views"><button class="active" data-page="explore">Experiment explorer</button><button data-page="bundles">Measurement bundles</button><button data-page="coverage">Geometry coverage</button><button data-page="methods">Method & controls</button></nav></header>
<script>
(() => {
  document.getElementById('back-button').addEventListener('click', event => {
    if (window.history.length > 1) {
      event.preventDefault();
      window.history.back();
    }
  });
  const key = 'tcp-segmentation-theme';
  const root = document.documentElement;
  const button = document.getElementById('theme-toggle');
  const label = document.getElementById('theme-label');
  const system = typeof matchMedia === 'function' ? matchMedia('(prefers-color-scheme: dark)') : null;
  let explicit = false;
  try { explicit = ['light', 'dark'].includes(localStorage.getItem(key)); } catch (_) {}
  function apply(theme) {
    const dark = theme === 'dark';
    root.dataset.theme = dark ? 'dark' : 'light';
    button.setAttribute('aria-pressed', String(dark));
    button.setAttribute('aria-label', dark ? 'Switch to light mode' : 'Switch to dark mode');
    button.title = dark ? 'Switch to light mode' : 'Switch to dark mode';
    label.textContent = dark ? 'Light mode' : 'Dark mode';
  }
  apply(root.dataset.theme);
  button.addEventListener('click', () => {
    const next = root.dataset.theme === 'dark' ? 'light' : 'dark';
    explicit = true;
    apply(next);
    try { localStorage.setItem(key, next); } catch (_) {}
  });
  const followSystem = event => { if (!explicit) apply(event.matches ? 'dark' : 'light'); };
  if (system && system.addEventListener) system.addEventListener('change', followSystem);
  else if (system && system.addListener) system.addListener(followSystem);
})();
</script>
<main><div class="metrics" id="metrics"></div><div class="notice"><strong>Offline measurement plans.</strong> No DPI was measured. A real result requires a calibrated censorship detector. Expected Linux silence after deliberate packet expiry is not a censorship signal.</div>
<div class="notice"><strong>Example measurement bundle:</strong> __COMPACT_HIGHLIGHT__</div>
<div id="explore" class="page"><div class="workspace"><aside class="panel sidebar"><div class="panelhead"><h2>Experiment library</h2></div><div class="filters"><input id="search" type="search" placeholder="Search ID, geometry, or tag…" aria-label="Search experiments"><div class="filterrow"><select id="family" aria-label="Visibility family"><option value="">All packet families</option><option value="ttl_valid">TTL / valid checksum</option><option value="full_bad_checksum">Full TTL / bad checksum</option><option value="ttl_bad_checksum">TTL / bad checksum</option></select><select id="holes" aria-label="Maximum holes"><option value="">Any holes</option><option value="0">0 holes</option><option value="1">1 hole</option><option value="2">2 holes</option></select></div></div><div class="listmeta"><span id="resultcount"></span><span>Cost → ID</span></div><div class="probelist" id="probelist"></div><div class="listfooter"><button class="smallbtn" id="previous">← Previous</button><span id="pageno"></span><button class="smallbtn" id="next">Next →</button></div></aside><article class="panel detail" id="detail"></article></div></div>
<div id="bundles" class="page contentpage hide"></div><div id="coverage" class="page contentpage hide"></div><div id="methods" class="page contentpage hide"></div><div class="footer">Self-contained research browser · no external scripts or network access · all sequence offsets are relative to the genuine client ISN + 1</div></main>
<template id="combined-figure">__COMBINED_SVG__</template><script id="results" type="application/json">__RESULTS_JSON__</script><script>
'use strict';
const D=JSON.parse(document.getElementById('results').textContent),P=D.probes||[],T=D.meta?.template||{},C=D.meta?.config||{};
const $=id=>document.getElementById(id),E=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])),N=v=>Number(v||0).toLocaleString(),J=x=>E(JSON.stringify(x,null,2));
const fnames={ttl_valid:'Server-expiring TTL · valid checksum',full_bad_checksum:'Full TTL · invalid checksum',ttl_bad_checksum:'Server-expiring TTL · invalid checksum'};
let active=P[0]?.id,page=0,filtered=P.slice(),pageSize=35;
const templateLength=T.length??T.record_length??0,sniStart=T.sni_start??0,sniLength=T.sni_length??16;
function pills(p){return `<span class="pill">${E(fnames[p.family]||p.family)}</span>`+(p.tags||[]).map(t=>`<span class="pill purple">${E(t.replaceAll('_',' '))}</span>`).join('')+(p.dp_cases||[]).map(c=>`<span class="pill orange">Geometry ${E(c)}</span>`).join('');}
function costValue(p){return p.cost??((p.data_packets??p.segments?.length??0)+(C.h??C.connection_overhead??C.overhead??4));}
function metrics(){
 let cases=D.coverage?.cases||{},keys=Object.keys(cases),covered=keys.filter(k=>(cases[k]?.probe_ids||[]).length).length;
 let families=new Set(P.map(p=>p.family)).size;
 let items=[[P.length,'retained experiment plans'],[families,'packet families'],[D.bundles?.length||0,'measurement bundles'],[`${covered}/${keys.length}`,'generic geometry fixtures represented'],['0','real DPI measurements']];
 $('metrics').innerHTML=items.map(([n,l])=>`<div class="metric"><b>${N(n)==='NaN'?E(n):N(n)}</b><span>${E(l)}</span></div>`).join('');
}
function filter(){
 page=0;
 let q=$('search').value.toLowerCase(),family=$('family').value,holes=$('holes').value;
 filtered=P.filter(p=>(!q||JSON.stringify([p.id,p.title,p.source,p.tags,p.dp_cases,p.segments.map(s=>[s.interval,s.start_region,s.end_region,s.start_label,s.end_label])]).toLowerCase().includes(q))&&(!family||p.family===family)&&(holes===''||String(p.max_holes)===holes)).sort((a,b)=>costValue(a)-costValue(b)||a.id.localeCompare(b.id));
 list();
}
function list(){let pages=Math.max(1,Math.ceil(filtered.length/pageSize));page=Math.max(0,Math.min(page,pages-1));$('resultcount').textContent=`${N(filtered.length)} experiments`;$('pageno').textContent=`${page+1} / ${pages}`;$('previous').disabled=page===0;$('next').disabled=page===pages-1;$('probelist').innerHTML=filtered.slice(page*pageSize,(page+1)*pageSize).map(p=>`<button class="probeitem ${p.id===active?'selected':''}" data-probe="${E(p.id)}"><span class="id">${E(p.id)}</span><span class="meta">C=${E(costValue(p))} · ${E(p.data_packets??p.segments?.length)} data</span><span class="title">${E(p.title||p.source||'Interval history')}</span><span class="meta">${E(p.max_holes??'?')} max holes · ${E(p.family.replaceAll('_',' '))}</span></button>`).join('')||'<div class="empty">No experiments match these filters.</div>';$('probelist').querySelectorAll('[data-probe]').forEach(b=>b.onclick=()=>select(b.dataset.probe));}
function sequence(p){
  const segs=p.segments||[],height=380+segs.length*84;
  let svg=`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1000 ${height}" role="img" aria-label="Packet sequence with symbolic stream positions"><rect width="1000" height="${height}" fill="white"/><g font-family="Helvetica,Arial,sans-serif" fill="#183147" font-size="12">`;
  for(const [x,name,color] of [[110,'Client / attacker','#117a8a'],[505,'DPI observation point','#7450b2'],[895,'Linux server','#42566d']]){
    svg+=`<rect x="${x-91}" y="12" width="182" height="36" rx="8" fill="${color}"/><text x="${x}" y="35" fill="white" font-weight="700" text-anchor="middle">${name}</text><line x1="${x}" y1="52" x2="${x}" y2="${height-63}" stroke="#d7e0e8" stroke-dasharray="5 5"/>`;
  }
  function arrow(y,a,b,label,color='#738295',second='',regions=''){
    if(regions)svg+=`<text x="${(a+b)/2}" y="${y-29}" text-anchor="middle" fill="${color}" font-size="9.5">${E(regions)}</text>`;
    svg+=`<text x="${(a+b)/2}" y="${y-15}" text-anchor="middle" fill="${color}" font-size="10.5">${E(label)}</text>`;
    if(second)svg+=`<text x="${(a+b)/2}" y="${y-2}" text-anchor="middle" fill="${color}" font-size="10">${E(second)}</text>`;
    svg+=`<line x1="${a}" x2="${b}" y1="${y+8}" y2="${y+8}" stroke="${color}" stroke-width="2"/><polygon points="${b},${y+8} ${b-8*(b>a?1:-1)},${y+4} ${b-8*(b>a?1:-1)},${y+12}" fill="${color}"/>`;
  }
  arrow(88,110,895,'SYN · SEQ=ISN_C · ordinary TTL, valid checksum');
  arrow(133,895,110,'SYN|ACK · learn actual ISN_S · ACK=ISN_C+1');
  arrow(178,110,895,'ACK · SEQ=ISN_C+1 · ACK=ISN_S+1 · established');
  segs.forEach((s,i)=>{
    const y=245+i*84,color=s.variant==='T'?'#b96c20':'#087f8d',ttl=s.visibility!=='full';
    arrow(y,110,505,`${i+1}. ${s.variant}: ${s.interval}`,color,`SEQ=${s.seq_expression}`,`${s.start_region} → ${s.end_region}`);
    if(ttl)svg+=`<line x1="515" x2="740" y1="${y+8}" y2="${y+8}" stroke="${color}" stroke-dasharray="5 4"/><text x="752" y="${y+14}" fill="${color}" font-size="22">×</text><text x="640" y="${y+30}" text-anchor="middle" fill="#6c7f90" font-size="11">expires before Linux</text>`;
    else svg+=`<line x1="515" x2="880" y1="${y+8}" y2="${y+8}" stroke="${color}" stroke-dasharray="5 4"/><text x="885" y="${y+14}" fill="#bb493c" font-size="22">×</text><text x="700" y="${y+30}" text-anchor="middle" fill="#bb493c" font-size="11">invalid TCP checksum: discard</text>`;
    svg+=`<text x="120" y="${y+31}" fill="#6c7f90" font-size="10">${s.payload_bytes} bytes · ACK=ISN_S+1 · ${E(s.checksum)} checksum</text>`;
  });
  arrow(265+segs.length*84,110,895,'Cleanup RST|ACK · actual Linux frontier: SEQ=ISN_C+1');
  return svg+`<text x="500" y="${height-23}" text-anchor="middle" fill="#6c7f90" font-size="11">Symbols bind once for this domain pair. Linux data frontier does not advance.</text></g></svg>`;
}

// Split a packet only for drawing. Both templates keep the original TCP axis;
// each template's own hostname boundaries decide which bytes get a color.
function intervalParts(start,end,record){
  const hostnameStart=record.sni_start,hostnameEnd=record.sni_end,parts=[];
  const add=(kind,a,b)=>{if(a<b)parts.push({kind,start:a,end:b});};
  add('framing',start,Math.min(end,hostnameStart));
  add('hostname',Math.max(start,hostnameStart),Math.min(end,hostnameEnd));
  add('framing',Math.max(start,hostnameEnd),end);
  return parts;
}

function intervals(p){
  const segs=p.segments||[],bindings=T.bindings||{},records=T.records||{},length=T.length;
  // One linear scale for every row. Wide records scroll instead of shrinking
  // hostname letters until they overlap or truncating part of the domain.
  const x0=185,width=Math.max(745,length*8),viewWidth=x0+width+36;
  const packetY=274,rowPitch=82,plotBottom=packetY+segs.length*rowPitch,height=plotBottom+48;
  const x=offset=>x0+offset/length*width,byteWidth=width/length;
  const coordinate=offset=>offset===bindings.TLS_START?'TLS_START':offset===bindings.TLS_END?'TLS_END':offset===bindings.SNI?'SNI':`SNI${offset>bindings.SNI?'+':''}${offset-bindings.SNI}`;
  let svg=`<svg xmlns="http://www.w3.org/2000/svg" class="byte-intervals" style="min-width:${Math.max(1000,viewWidth>1200?viewWidth:1000)}px" viewBox="0 0 ${viewWidth} ${height}" role="img" aria-label="TLS byte intervals with hostname characters at their exact stream positions">
    <title>Packet payload ranges and hostname byte positions</title>
    <desc>Gray rectangles contain TLS fields outside the hostname. Orange and teal byte cells contain hostname bytes from templates T and B. Every row uses the same linear TCP payload coordinate axis.</desc>
    <rect width="${viewWidth}" height="${height}" fill="white"/>
    <g font-family="Helvetica,Arial,sans-serif" fill="#63788b" font-size="10.5">
    <text x="15" y="22" fill="#183147" font-size="13" font-weight="700">TLS record bytes · one shared TCP payload axis</text>
    <rect class="tls-framing" x="185" y="36" width="14" height="12" fill="#e2e8ef"/>
    <text x="205" y="46">TLS fields outside hostname</text>
    <rect x="415" y="36" width="14" height="12" fill="#c78335"/><text x="435" y="46">T hostname bytes</text>
    <rect x="565" y="36" width="14" height="12" fill="#2292a0"/><text x="585" y="46">B hostname bytes</text>`;
  const sameEnd=records.T.sni_end===records.B.sni_end;
  const ticks=[['TLS_START',76,'start'],['SNI',94,'start'],['SNI_END',76,'end'],['TLS_END',76,'end']];
  for(const [symbol,y,anchor] of ticks){
    const position=bindings[symbol];
    svg+=`<line x1="${x(position)}" x2="${x(position)}" y1="138" y2="${plotBottom-14}" stroke="#dfe5ec"/><text x="${x(position)}" y="${y}" text-anchor="${anchor}">${symbol}</text>`;
  }
  if(sameEnd){
    svg+=`<text x="${x(records.T.sni_end)}" y="112" text-anchor="end">TARGET_SNI_END = BENIGN_SNI_END</text>`;
  }else{
    for(const [key,label,y] of [['T','TARGET_SNI_END',112],['B','BENIGN_SNI_END',129]]){
      svg+=`<line x1="${x(records[key].sni_end)}" x2="${x(records[key].sni_end)}" y1="138" y2="${plotBottom-14}" stroke="#dfe5ec" stroke-dasharray="3 4"/><text x="${x(records[key].sni_end)}" y="${y}" text-anchor="end">${label}</text>`;
    }
  }
  function drawRange(start,end,key,y,row){
    const record=records[key],color=key==='T'?'#c78335':'#2292a0';
    let out=`<g class="byte-row" data-row="${row}" data-template="${key}" data-start="${start}" data-end="${end}">`;
    for(const part of intervalParts(start,end,record)){
      const a=part.start,b=part.end,w=x(b)-x(a),hostname=part.kind==='hostname';
      out+=`<g class="byte-part" data-kind="${part.kind}" data-start="${a}" data-end="${b}"><title>${E(`${key}: [${coordinate(a)}, ${coordinate(b)}) · ${b-a} ${hostname?'hostname':'other TLS'} bytes`)}</title><rect class="${hostname?'hostname-range':'tls-framing'}" x="${x(a)}" y="${y}" width="${w}" height="24" fill="${hostname?color:'#e2e8ef'}"/>`;
      if(hostname){
        // Center each ASCII/IDNA byte in its own true stream cell. A hostname
        // fragment is never anchored at the beginning of the whole packet.
        for(let position=a;position<b;position++){
          const hex=record.record_hex.slice(position*2,position*2+2),character=String.fromCharCode(parseInt(hex,16));
          out+=`<line x1="${x(position)}" x2="${x(position)}" y1="${y}" y2="${y+24}" stroke="white" stroke-opacity="0.25"/><text class="hostname-byte" data-byte="${position}" x="${x(position)+byteWidth/2}" y="${y+16}" fill="white" font-family="ui-monospace,SFMono-Regular,Consolas,monospace" font-size="11" text-anchor="middle"><title>${E(`${coordinate(position)} · 0x${hex}`)}</title>${E(character)}</text>`;
        }
      }else{
        const label=b<=record.sni_start?'TLS fields before hostname':'TLS fields after hostname';
        if(w>label.length*6+12)out+=`<text class="framing-label" x="${(x(a)+x(b))/2}" y="${y+16}" text-anchor="middle" fill="#63788b">${label}</text>`;
      }
      out+='</g>';
    }
    out+=`<rect x="${x(start)}" y="${y}" width="${x(end)-x(start)}" height="24" fill="none" stroke="#738295" stroke-width="0.6"/>`;
    return out+'</g>';
  }
  for(const [key,y,label] of [['T',153,'Template T · target'],['B',196,'Template B · benign']]){
    svg+=`<text x="15" y="${y+16}" font-size="11.5" fill="#183147">${label}</text>`;
    svg+=drawRange(0,length,key,y,`template-${key}`);
  }
  svg+=`<text x="15" y="244" font-size="11.5" font-weight="700" fill="#183147">Send order ↓</text><text x="185" y="244">Reference rows above show the complete templates; packet rows below show only transmitted slices.</text>`;
  segs.forEach((s,i)=>{
    const y=packetY+i*rowPitch,start=bindings[s.start],end=bindings[s.end];
    svg+=`<text x="15" y="${y+16}" font-size="12" fill="#183147">Packet ${i+1} · ${E(s.variant)}</text><text x="185" y="${y-10}">${E(s.interval)}</text><text x="${x(length)}" y="${y-10}" text-anchor="end">${end-start} payload bytes</text>`;
    svg+=drawRange(start,end,s.variant,y,`packet-${i+1}`);
    svg+=`<text x="185" y="${y+41}" font-size="9.5">${E(s.start_region)} → ${E(s.end_region)}</text>`;
  });
  return svg+`<text x="185" y="${height-26}">One character per hostname byte. Gray parts carry TLS fields, not domain text. TCP/IP headers are outside this axis.</text><text x="185" y="${height-9}">SNI marks the hostname start; SNI_END marks the longer name's end. Each template retains its own hostname end.</text></g></svg>`;
}

function select(id){
  const p=P.find(probe=>probe.id===id);if(!p)return;active=id;list();
  const segs=p.segments||[],profile=T.profile||{};
  $('detail').innerHTML=`
    <div class="detailhead">
      <div class="flex"><span class="eyebrow" style="color:var(--teal)">${E(p.id)} / ${E(p.source)}</span><span class="pill purple">Actual result: unmeasured</span></div>
      <h2>${E(p.title)}</h2>
      <p class="caption mono">T = ${E(p.target_hostname)} · B = ${E(p.benign_hostname)}</p>
      <div class="pills">${pills(p)}</div>
      <div class="detailstats"><div><b>${segs.length}</b><span>data packets</span></div><div><b>${p.cost}</b><span>data + handshake/cleanup</span></div><div><b>${p.max_holes}</b><span>max holes</span></div><div><b>${p.execution_packets}</b><span>planned packets with controls/repetitions</span></div></div>
    </div>
    <section class="section"><div class="flex"><h3>Packet exchange</h3><button class="smallbtn" id="downloadsvg">Download SVG</button></div><div class="diagram" id="seqfigure">${sequence(p)}</div></section>
    <section class="section"><h3>Common and differing hostname regions</h3>${regionMap()}</section>
    <section class="section"><div class="flex"><h3>Symbolic byte intervals</h3><button class="smallbtn" id="downloadintervalsvg">Download interval SVG</button></div><p>All rows share one linear TCP payload byte axis. Gray shows TLS fields outside the hostname; colored cells show hostname characters at their actual byte positions. T/B identify the source ClientHello template. Complete templates appear first, followed by packet slices in send order. Long records scroll horizontally to keep every character legible.</p><div class="diagram" id="intervalfigure">${intervals(p)}</div>
      <div class="tablewrap"><table><thead><tr><th>#</th><th>Symbolic interval</th><th>SEQ</th><th>Bytes</th><th>Template</th><th>SNI substring</th><th>TTL / checksum</th></tr></thead><tbody>
      ${segs.map((s,i)=>`<tr><td>${i+1}</td><td class="mono">${E(s.interval)}<div class="muted">${E(s.start_label)}<br>${E(s.end_label)}</div></td><td class="mono">${E(s.seq_expression)}</td><td>${s.payload_bytes}</td><td>${s.variant}</td><td class="mono">${E(s.hostname_slice)}</td><td>${E(s.visibility==='full'?'ordinary TTL':'server-expiring TTL')} / ${E(s.checksum)}</td></tr>`).join('')}
      </tbody></table></div><p class="caption">All ACK fields use SERVER_ISN+1. Every framing packet and gap fill counts toward the data-packet bound.</p>
    </section>
    <section class="section"><h3>Template validity and length differences</h3><div class="callout">${E(profile.note||'')}</div><p>All-target and all-benign controls reconstruct their independently validated complete templates using exactly the same intervals and packet classes. No mixed-stream reconstruction policy or DPI outcome is predicted.</p></section>
    <section class="section"><h3>Execution and interpretation</h3><p>Establish a real ordinary connection and learn the actual server ISN. Calibrate visibility, checksums and the policy detector before executing a plan. Send the ordered data schedule without waiting for server data ACKs, then clean up using the genuine Linux frontier.</p><p>Silence, ordinary resets, ICMP expiry and timeouts alone do not establish censorship.</p><details><summary>Full symbolic program record</summary><pre>${J(p)}</pre></details></section>`;
  $('downloadsvg').onclick=()=>download(`${p.id}.svg`,sequence(p),'image/svg+xml');
  $('downloadintervalsvg').onclick=()=>download(`${p.id}_byte_intervals.svg`,intervals(p),'image/svg+xml');
}

function uText(){return 'SNI';}

function download(name,content,type='application/json'){let a=document.createElement('a'),url=URL.createObjectURL(new Blob([content],{type}));a.href=url;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
function showPage(id){document.querySelectorAll('.page').forEach(p=>p.classList.toggle('hide',p.id!==id));document.querySelectorAll('.nav button').forEach(b=>b.classList.toggle('active',b.dataset.page===id));}
function bundleView(){
 $('bundles').innerHTML=`<section class="panel"><div class="section"><h2 style="margin:0 0 7px;font-size:22px">Multi-connection measurement bundles</h2><p>Each listed program uses a fresh connection. Costs include the declared matched controls and repetitions. Actual results remain unmeasured.</p></div></section>`+(D.bundles||[]).map(b=>`<section class="panel"><div class="section"><div class="eyebrow" style="color:var(--teal)">${E(b.id)}</div><h3 style="font-size:20px;margin:4px 0 12px">${E(b.title)}</h3><div class="gridtwo"><div class="statbox"><b>${E(b.data_packets)} data · ${E(b.connections)} connections</b><span>nominal bundle cost ${E(b.cost)}</span></div><div class="statbox"><b>${E(b.execution_packets)}</b><span>nominal packets including controls and repetitions</span></div></div><p>${b.probe_ids.map(id=>`<button class="smallbtn" data-jump="${E(id)}">${E(id)}</button>`).join(' ')}</p><details><summary>Packet programs and costs</summary><pre>${J(b)}</pre></details></div></section>`).join('');
 $('bundles').querySelectorAll('[data-jump]').forEach(b=>b.onclick=()=>{showPage('explore');select(b.dataset.jump);window.scrollTo({top:0,behavior:'smooth'});});
}
function coverageView(){let cases=D.coverage?.cases||D.coverage?.generic_fixtures||{},keys=Object.keys(cases),exact=keys.length===20&&keys.every(k=>/^[A-T]$/.test(k));$('coverage').innerHTML=`<section class="panel"><div class="section"><h3>Combined experiment grouping</h3><p>All retained experiments grouped by packet family and geometry features. Feature counts may overlap.</p><div class="diagram">${$('combined-figure').innerHTML}</div></div></section><section class="panel"><div class="section"><h2 style="margin:0 0 8px;font-size:22px">${exact?'Dharmapurikar–Paxson geometry coverage':'Generic interval geometry coverage'}</h2><p>These are local relationships between an incoming segment and buffered reference regions. They are coverage targets, not an unknown DPI's reconstruction oracle. Fixtures may be embedded into longer TLS-completing histories.</p>${exact?'':'<div class="notice"><strong>Exact Figure 4 A–T mapping unverified.</strong> The fixtures below use descriptive generic geometry names. They do not establish coverage of all 20 published cases.</div>'}<div class="casegrid">${keys.map(k=>{let c=cases[k]||{},ids=c.probe_ids||[];return `<div class="case"><div class="flex"><span class="${exact?'letter':'mono'}" style="${exact?'':'font-size:12px;font-weight:700;overflow-wrap:anywhere'}">${E(k)}</span><span class="pill ${ids.length?'':'orange'}">${ids.length?'represented':c.applicable===false?'not applicable':'not retained'}</span></div><p>${E(c.description||c.name||'Local interval geometry')}</p><p>${ids.length} retained witnesses</p>${c.skip_reason?`<p>${E(c.skip_reason)}</p>`:''}${ids.length?`<button class="smallbtn" data-casejump="${E(ids[0])}">View ${E(ids[0])} →</button>`:''}</div>`;}).join('')}</div><details><summary>Coverage evidence and declared fixture mappings</summary><pre>${J(D.coverage||{})}</pre></details></div></section><section class="panel"><div class="section"><h3>Search coverage limits</h3><p>Different arrival histories are retained independently even when their final union coverage agrees. A missing unbounded future suffix is not counted as a hole.</p><pre>${J(D.meta?.search||D.search||{})}</pre></div></section>`;$('coverage').querySelectorAll('[data-casejump]').forEach(b=>b.onclick=()=>{showPage('explore');select(b.dataset.casejump);window.scrollTo({top:0,behavior:'smooth'});});}
function regionMap(){
  const regions=T.sni_regions||[];
  return `<p>COMMON means identical hostname bytes at the same SNI-relative positions. Region offsets are local: COMMON_2+2 means two bytes into COMMON_2. A boundary may end one region and start another; the cut table lists both.</p>
  <details ${regions.length<=8?'open':''}><summary>Hostname region map (${regions.length} regions)</summary><div class="tablewrap"><table><thead><tr><th>Region</th><th>SNI interval</th><th>Target bytes</th><th>Benign bytes</th></tr></thead><tbody>
  ${regions.map(r=>`<tr><td><span class="pill ${r.kind==='common'?'':'orange'}">${E(r.name)}</span></td><td class="mono">${E(r.interval)}</td><td class="mono">${r.target_text?E(r.target_text):'<span class="muted">absent</span>'}</td><td class="mono">${r.benign_text?E(r.benign_text):'<span class="muted">absent</span>'}</td></tr>`).join('')}
  </tbody></table></div></details><p class="caption">Matching text at different offsets is not a common region on this TCP sequence axis. TARGET_ONLY and BENIGN_ONLY mark unequal-length hostname tails; they do not compare hostname bytes against the other template's framing.</p>`;
}

function methodsView(){
  const definitions=T.symbol_definitions||{},bindings=T.bindings||{},records=T.records||{};
  $('methods').innerHTML=`
    <div class="gridtwo">
      <section class="panel"><div class="section"><h3>Two valid TLS templates</h3><table><thead><tr><th>Template</th><th>Domain</th><th>Hostname bytes</th><th>Hostname end</th><th>Padding bytes</th></tr></thead><tbody>
        ${['T','B'].map(key=>`<tr><td>${key}</td><td class="mono">${E(records[key].hostname)}</td><td>${records[key].sni_length}</td><td class="mono">${key==='T'?'TARGET_SNI_END':'BENIGN_SNI_END'}</td><td>${records[key].padding_bytes===null?'not added':records[key].padding_bytes}</td></tr>`).join('')}
      </tbody></table><p>Common record length: ${T.length} bytes. Both hostname fields begin at SNI.</p><div class="callout">${E(T.profile.note)}</div><p>When hostname lengths differ, zero-filled RFC 7685 padding makes total record sizes equal. The actual SNI lengths remain different. Matching symbols always refer to identical TCP sequence positions across the two templates.</p></div></section>
      <section class="panel"><div class="section"><h3>SNI-relative byte offsets</h3><p>SNI is the hostname start. SNI+8 means eight bytes after SNI; SNI-2 means two bytes before it. Offsets are recalculated for each domain pair, and duplicate byte boundaries are searched once.</p><p class="mono">Example notation: [SNI+2, SNI+8)<br>SEQ = CLIENT_ISN + 1 + SNI+2<br>TARGET_SNI_END and BENIGN_SNI_END identify the two name ends.</p><details><summary>Definitions and resolved byte bindings</summary><div class="tablewrap"><table><thead><tr><th>Symbol</th><th>Definition</th><th>Resolved offset</th></tr></thead><tbody>${Object.keys(definitions).map(name=>`<tr><td class="mono">${E(name)}</td><td>${E(definitions[name])}</td><td>${bindings[name]}</td></tr>`).join('')}</tbody></table></div></details></div></section>
    </div>
    <section class="panel"><div class="section"><h3>Common and differing hostname regions</h3>${regionMap()}</div></section>
    <section class="panel"><div class="section"><h3>Costs and controls</h3><p>Each program uses a fresh connection. Nominal cost is data packets + four overhead packets: the three-packet handshake and one client reset. The plan includes ${C.repeats} repetitions of the mixed test, all-target control, and all-benign control.</p><p>Controls retain the exact symbolic intervals, arrival order, visibility and checksum classes. Only payload slices are replaced. Invalid controls or route drift are quality metadata. Actual observations remain empty.</p><pre>${J(D.cost_contract)}</pre></div></section>
    <section class="panel"><div class="section"><h3>Only two automatic output files</h3><p>The script writes <code>index.html</code> and <code>results.json</code>. Validation, search counts, bindings and source hash are embedded. Figures, CSV and trial-plan files are created only when you choose a download below.</p><div class="pills"><button class="smallbtn" id="downloadjson">Download results JSON</button><button class="smallbtn" id="downloadcsv">Download packet CSV</button><button class="smallbtn" id="downloadtrials">Download trial plan JSONL</button></div></div></section>
    <section class="panel"><div class="section"><h3>Backtracking scope</h3><p>The search resolves symbolic endpoints to bytes, constructs ordered histories with reversible choices, and retains complete histories under packet/hole bounds. Payloads and final programs are sampled. Resource cutoffs are reported; the retained library and greedy bundles are not global optima.</p><p>Geometry fixtures use fractions of SNI_LENGTH. If a short name collapses distinct fixture positions, that case is skipped rather than relabeled as represented.</p><pre>${J(D.meta.search)}</pre><details><summary>Validation and provenance</summary><pre>${J({validation:D.validation,provenance:D.provenance})}</pre></details><details><summary>Run settings and requirements</summary><pre>${J({settings:C,requirements:D.run_quality_contract})}</pre></details></div></section>
    <section class="panel"><div class="section"><h3>Sources</h3><p><a href="https://www.rfc-editor.org/rfc/rfc6066.html" target="_blank" rel="noopener">RFC 6066: SNI</a> · <a href="https://www.rfc-editor.org/rfc/rfc7685.html" target="_blank" rel="noopener">RFC 7685: ClientHello padding</a> · <a href="https://www.usenix.org/legacy/event/sec05/tech/full_papers/dharmapurikar/dharmapurikar.pdf" target="_blank" rel="noopener">TCP reassembly geometry reference</a></p><p>Exact Figure 4 A–T mapping is unverified. No real DPI or Linux replay has been performed.</p></div></section>`;
  $('downloadjson').onclick=()=>download('results.json',JSON.stringify(D,null,2));
  $('downloadcsv').onclick=()=>{
    const rows=[['probe_id','packet','start_symbol','end_symbol','seq_expression','bytes','template','visibility','checksum','start_region','end_region','payload_hex']];
    for(const p of P)for(const [index,s] of p.segments.entries())rows.push([p.id,index+1,s.start,s.end,s.seq_expression,s.payload_bytes,s.variant,s.visibility,s.checksum,s.start_region,s.end_region,s.payload_hex]);
    const csv=rows.map(row=>row.map(value=>'"'+String(value).replaceAll('"','""')+'"').join(',')).join('\r\n')+'\r\n';
    download('packet_details.csv',csv,'text/csv');
  };
  $('downloadtrials').onclick=()=>{
    const rows=[];
    for(const p of P)for(let repetition=1;repetition<=C.repeats;repetition++)for(const [type,override] of [['test',null],['all_target','T'],['all_benign','B']]){
      rows.push(JSON.stringify({trial_id:`${p.id}_${type}_R${repetition}`,probe_id:p.id,type,repetition,fresh_connection:true,segment_variant_override:override,packet_program_reference:{file:'results.json',probe_id:p.id},keep_symbolic_intervals_and_packet_classes:true,planned_wire_packets:p.cost,status:'not_run',evaluable:null,observed_censored:null,quality_failure:null,actual_wire_packets:null}));
    }
    download('measurement_plan.jsonl',rows.join('\n')+'\n','application/x-ndjson');
  };
}

['search','family','holes'].forEach(id=>$(id).addEventListener(id==='search'?'input':'change',filter));$('previous').onclick=()=>{page--;list();$('probelist').scrollTop=0;};$('next').onclick=()=>{page++;list();$('probelist').scrollTop=0;};document.querySelectorAll('.nav button').forEach(b=>b.onclick=()=>showPage(b.dataset.page));
$('holes').innerHTML='<option value="">Any holes</option>'+[...new Set(P.map(p=>p.max_holes))].sort((a,b)=>a-b).map(n=>`<option value="${n}">${n} holes</option>`).join('');
metrics();filter();if(active)select(active);else $('detail').innerHTML='<div class="empty">No experiments were retained.</div>';bundleView();coverageView();methodsView();
</script></body></html>'''


if __name__ == "__main__":
    if len(sys.argv) != 1:
        raise SystemExit("Edit the variables at the top, then run: python3 tcp_segmentation.py")
    if not __debug__:
        raise SystemExit("Run without -O so independent validation stays enabled.")
    try:
        main()
    except ValueError as error:
        raise SystemExit(f"Settings error: {error}") from error
