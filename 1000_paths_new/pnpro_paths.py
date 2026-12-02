#!/usr/bin/env python3
"""Generic PNPRO simulation, ordered goals and k-shortest history-cost words.

ONE FILE: settings, parser, simulator, Dijkstra, packet JSONL and HTML exports.
Python 3.11+ standard library only. Unsupported constructs raise an error.
Read Model.successors(), CompactQueryGraph, then dijkstra_ordered_k_paths().

COLOR_VARIANT_CLASSES selects which scalar color identities may be consistently
renamed within one path. Other bindings distinguish paths before stage quotas.
The renaming history survives checkpoints, reconnection and saved-run replay;
reuse and a new identity remain different paths. Empty selection binds all
colors. Product class names select their scalar component domains.
"""
from pathlib import Path

# ====================== 1. MODEL AND K-SHORTEST QUERY ======================
HERE = Path(__file__).resolve().parent
MODEL_FILE = HERE / "model" / "tcp_lifecycle_measurement.PNPRO"
PAGE = "CPN"                            # None selects the only GSPN page.
K = 1000                               # Requested COMPLETE paths through ALL ordered goals.
SEARCH_MODE = 'staged'                  # Per-stage quotas; save only COMPLETE paths through ALL stable goals.
                                        # 'global': uncapped final paths; 'all_goals': K total mixed endpoints.
PATHS_PER_STAGE = [100, 100, K]          # One quota per ordered goal. Final count <= min(K, last quota).
                                        # A single integer applies the same cap to every goal.
COST_MODE = 'pdf'                       # N+A+2W+kappa*T, with the configured W rule below.
PATH_IDENTITY = "classes"                # Group only selected-class renamings.
                                        # Legacy: "transitions" groups all bindings;
                                        # "bindings" distinguishes every bound word.
COLOR_VARIANT_CLASSES = ("L_ISN", "R_ISN") # Only these classes may vary within a path.
                                        # Other bindings distinguish paths BEFORE quotas.
                                        # () distinguishes all bound words. Product
                                        # classes select their scalar components.
START_MARKING = None                    # None = saved PNPRO marking.
                                        # A dict supplies a FULL new marking;
                                        # unlisted places then start empty.

# ======================= 2. ENDPOINT REQUIREMENTS ========================
GOALS = [{"TCP_ESTABLISHED": 1, "HANDSHAKE_DONE_SERVER": 1,
          "A_READY_ATTACKER": 1, "RL_EMPTY_NETWORK": 1}]
                                        # OR between dicts; AND inside a dict.
GOAL_MATCH = "exact"                    # Equality on LISTED places only.
GOAL_EMPTY_PLACES = [
    "SEG_CHECKSUM_NETWORK", "SEG_CHECKSUM_RL_NETWORK",
    "P_ATTACKER_TO_NIDS_NETWORK", "SEG_TTL_NETWORK", "P_LR_NETWORK", "P_SYN_ACK_RL_NETWORK", "P_ACK_RL_NETWORK",
    "P_RST_BLIND_RL_NETWORK", "P_RST_KNOWN_RL_NETWORK",
    "P_RST_END1_RL_NETWORK", "P_RST_END2_RL_NETWORK",
    "R_MAKE_SYNACK_SERVER", "R_MAKE_SYNACK_FRESH_SERVER",
    "R_MAKE_ACK_SERVER", "R_MAKE_RESET_SERVER",
    "R_MAKE_RESET_END1_SERVER", "R_MAKE_RESET_END2_SERVER",
    "POST_EST_SERVER", "R_MAKE_ACK_FIN_SERVER", "R_MAKE_RESET_END0_SERVER",
    "P_SYN_RL_NETWORK", "P_FIN_ACK_RL_NETWORK", "P_ACK_FIN_RL_NETWORK",
    "P_RST_END0_RL_NETWORK",
]
GOAL_NO_ZERO_COST_ENABLED = True         # Finish all enabled internal processing.

# Every ordered goal below must be stable: drain pending packet processing
# before counting it. Stability is not elapsed time; a new packet, explicit
# close/reconnect action or modeled timeout may then change the TCP state.
# Ordered goals retain full markings; staged mode pauses at each checkpoint.
# Set GOAL_SEQUENCE=[] to restore the original GOALS + static-cost query.
CLOSING_STATES = ["TCP_TIME_WAIT_SERVER", "TCP_CLOSE_SERVER"]
IDENTITY_CAPTURES = {
    "four_tuple": "CONNECTION_TUPLE_CONTEXT",
    "attacker_isn": "A_IRS_ATTACKER",
    "server_isn": "R_ISS_SERVER",
}
ESTABLISHED_REQUIREMENTS = {
    "TCP_ESTABLISHED": 1, "HANDSHAKE_DONE_SERVER": 1,
    "A_READY_ATTACKER": 1, "RL_EMPTY_NETWORK": 1, "TTL_IDLE_NETWORK": 1,
    "CHECKSUM_IDLE_NETWORK": 1,
}
GOAL_SEQUENCE = [
    {"label": "First stable ESTABLISHED", "places": ESTABLISHED_REQUIREMENTS,
     "empty": GOAL_EMPTY_PLACES, "stable": True, "capture": IDENTITY_CAPTURES},
    {"label": "Server closed (TIME_WAIT or CLOSE)",
     "places": {"A_READY_ATTACKER": 1, "RL_EMPTY_NETWORK": 1},
     "any_of": [{name: 1} for name in CLOSING_STATES],
     "empty": GOAL_EMPTY_PLACES, "stable": True,
     "stable_ignore": ["NEW_CONNECTION_ATTACKER"]},
    {"label": "Second stable ESTABLISHED", "places": ESTABLISHED_REQUIREMENTS,
     "empty": GOAL_EMPTY_PLACES, "stable": True, "capture": IDENTITY_CAPTURES},
]
# All history policy is editable here. First matching rule wins. Match uses
# shell-style wildcards; before/after patterns contain tokens; bindings use colors.
HISTORY_COSTS = {
 'w_mode': 'previous_attacker_packet',  # W=1 iff identical to the previous attacker send.
 # Packet identity uses the ACTUAL staged PNPRO fields, independent of the
 # send transition name, ordinary-reference state or attacker knowledge.
 # Equality is symbolic: these colors do not define numeric wire bytes.
 'repeat_packet_places': ['CONNECTION_TUPLE_CONTEXT', 'A_IRS_ATTACKER',
                          'SEG_FLAGS_NETWORK', 'SEG_SEQ_LEN_NETWORK',
                          'SEG_ACK_VALUE_NETWORK', 'SEG_TTL_NETWORK',
                          'SEG_CHECKSUM_NETWORK'],
 'repeat_packet_conditionals': [
     {'place': 'R_ISS_SERVER', 'when_any': [
         {'SEG_ACK_VALUE_NETWORK': '<ACK_ISS>'},
         {'SEG_ACK_VALUE_NETWORK': '<ACK_ISS1>'},
         {'SEG_ACK_VALUE_NETWORK': '<ACK_ISS2>'},
         {'SEG_ACK_VALUE_NETWORK': '<ACK_FUTURE>'},
         {'SEG_ACK_VALUE_NETWORK': '<ACK_OLD_FAR>'}]}],
 'weights': {'N': 1, 'A': 1, 'W': 2, 'T': 1},
 'packet_prefixes': ['PACKET_SEND_'],
 'attacker_suffix': '_ATTACKER',
 'reference_initial': 'setup_syn',
 'reference': [{'from': '*', 'match': 'INITIAL_CONNECTION_ATTACKER', 'to': 'setup_syn'},
               {'from': '*', 'match': 'SELECT_CONNECTION_ATTACKER', 'to': 'setup_syn'},
               {'from': 'setup_syn',
                'match': 'PACKET_SEND_A_send_S_ATTACKER',
                'bindings': {'SEG_SPAN': 'IRS_EMPTY', 'TTL': 'TTL_REACHES_SERVER', 'CHECKSUM': 'CHECKSUM_VALID'},
                'to': 'setup_synack'},
               {'from': 'setup_synack',
                'match': 'PACKET_SEND_Send_SYNACK_ISS_IRS*SERVER',
                'to': 'setup_ack'},
               {'from': 'setup_ack',
                'match': 'PACKET_SEND_A_send_A_learned_ATTACKER',
                'bindings': {'SEG_SPAN': 'RCV_NXT_EMPTY',
                             'SEG_ACK': 'ACK_ISS1',
                             'TTL': 'TTL_REACHES_SERVER', 'CHECKSUM': 'CHECKSUM_VALID'},
                'to': 'established'},
               {'from': '*',
                'match': 'R_finish_EST_segment__ESTABLISHED__NONE*SERVER',
                'after': {'TCP_ESTABLISHED': 1, 'HANDSHAKE_DONE_SERVER': 1},
                'to': 'established'},
               {'from': 'established',
                'match': 'PACKET_SEND_A_send_AF_learned_ATTACKER',
                'bindings': {'SEG_SPAN': 'RCV_NXT_EMPTY',
                             'SEG_ACK': 'ACK_ISS1',
                             'TTL': 'TTL_REACHES_SERVER', 'CHECKSUM': 'CHECKSUM_VALID'},
                'to': 'passive_ack'},
               {'from': 'passive_ack',
                'match': 'PACKET_SEND_Send_ACK_ISS_IRS_SERVER',
                'to': 'passive_fin'},
               {'from': 'passive_fin',
                'match': 'PACKET_SEND_R_shutdown_write__CLOSE_WAIT_SERVER',
                'to': 'passive_final_ack'},
               {'from': 'passive_final_ack',
                'match': 'PACKET_SEND_A_send_A_learned_ATTACKER',
                'bindings': {'SEG_SPAN': 'RCV_NXT_EMPTY',
                             'SEG_ACK': 'ACK_ISS2',
                             'TTL': 'TTL_REACHES_SERVER', 'CHECKSUM': 'CHECKSUM_VALID'},
                'to': 'closed'},
               {'from': 'established',
                'match': 'PACKET_SEND_R_shutdown_write__ESTABLISHED_SERVER',
                'to': 'active_ack_or_fin'},
               {'from': 'active_ack_or_fin',
                'match': 'PACKET_SEND_A_send_A_learned_ATTACKER',
                'bindings': {'SEG_SPAN': 'RCV_NXT_EMPTY',
                             'SEG_ACK': 'ACK_ISS2',
                             'TTL': 'TTL_REACHES_SERVER', 'CHECKSUM': 'CHECKSUM_VALID'},
                'to': 'active_peer_fin'},
               {'from': 'active_peer_fin',
                'match': 'PACKET_SEND_A_send_AF_learned_ATTACKER',
                'bindings': {'SEG_SPAN': 'RCV_NXT_EMPTY',
                             'SEG_ACK': 'ACK_ISS2',
                             'TTL': 'TTL_REACHES_SERVER', 'CHECKSUM': 'CHECKSUM_VALID'},
                'to': 'active_final_ack'},
               {'from': 'active_ack_or_fin',
                'match': 'PACKET_SEND_A_send_AF_learned_ATTACKER',
                'bindings': {'SEG_SPAN': 'RCV_NXT_EMPTY',
                             'SEG_ACK': 'ACK_ISS2',
                             'TTL': 'TTL_REACHES_SERVER', 'CHECKSUM': 'CHECKSUM_VALID'},
                'to': 'active_final_ack'},
               {'from': 'active_ack_or_fin',
                'match': 'PACKET_SEND_A_send_AF_learned_ATTACKER',
                'bindings': {'SEG_SPAN': 'RCV_NXT_EMPTY',
                             'SEG_ACK': 'ACK_ISS1',
                             'TTL': 'TTL_REACHES_SERVER', 'CHECKSUM': 'CHECKSUM_VALID'},
                'to': 'simultaneous_server_ack'},
               {'from': 'active_final_ack',
                'match': 'PACKET_SEND_Send_ACK_FIN_SERVER',
                'to': 'time_wait'},
               {'from': 'simultaneous_server_ack',
                'match': 'PACKET_SEND_Send_ACK_FIN_SERVER',
                'to': 'simultaneous_final_ack'},
               {'from': 'simultaneous_final_ack',
                'match': 'PACKET_SEND_A_send_A_learned_ATTACKER',
                'bindings': {'SEG_SPAN': 'RCV_NXT_EMPTY',
                             'SEG_ACK': 'ACK_ISS2',
                             'TTL': 'TTL_REACHES_SERVER', 'CHECKSUM': 'CHECKSUM_VALID'},
                'to': 'time_wait'},
               {'from': 'time_wait', 'match': 'WAIT_R_timeout__TIME_WAIT*SERVER', 'to': 'closed'},
               {'from': '*',
                'match': 'R_*__CLOSE__*SERVER',
                'after': {'TCP_CLOSE_SERVER': 1},
                'to': 'closed'},
               {'from': 'closed', 'match': 'NEW_CONNECTION_ATTACKER', 'to': 'reconnect'}],
 'events': [{'match': 'WAIT_*', 'packet': False, 'attacker': False, 'wait': 1, 'delivery': 'timer'},
            {'match': 'PACKET_SEND_WAIT_*',
             'packet': True,
             'attacker': False,
             'wait': 1,
             'delivery': 'attacker'},
            {'match': 'PACKET_SEND_A_send_*_learned_ATTACKER',
             'packet': True,
             'attacker': True,
             'delivery': 'dpi_only',
             'decision': 'protocol-check:{reference}:{name}:seq={SEG_SPAN}:ack={SEG_ACK}:delivery={delivery}:tuple={reuse_four_tuple}:attacker-isn={reuse_attacker_isn}:server-isn={reuse_server_isn}:checksum={CHECKSUM}',
             'bindings': {'TTL': 'TTL_NIDS_ONLY'}},
            {'match': 'PACKET_SEND_A_send_*_blind_ATTACKER',
             'packet': True,
             'attacker': True,
             'delivery': 'dpi_only',
             'decision': 'protocol-check:{reference}:{name}:seq={SEG_SPAN}:ack={SEG_ACK}:delivery={delivery}:tuple={reuse_four_tuple}:attacker-isn={reuse_attacker_isn}:server-isn={reuse_server_isn}:checksum={CHECKSUM}',
             'bindings': {'TTL': 'TTL_NIDS_ONLY'}},
            {'match': 'PACKET_SEND_A_send_*_ATTACKER',
             'packet': True,
             'attacker': True,
             'delivery': 'dpi_only',
             'decision': 'protocol-check:{reference}:{name}:seq={SEG_SPAN}:delivery={delivery}:tuple={reuse_four_tuple}:attacker-isn={reuse_attacker_isn}:server-isn={reuse_server_isn}:checksum={CHECKSUM}',
             'bindings': {'TTL': 'TTL_NIDS_ONLY'}},
            {'match': 'PACKET_SEND_A_send_*_learned_ATTACKER',
             'packet': True,
             'attacker': True,
             'delivery': 'server',
             'decision': 'protocol-check:{reference}:{name}:seq={SEG_SPAN}:ack={SEG_ACK}:delivery={delivery}:tuple={reuse_four_tuple}:attacker-isn={reuse_attacker_isn}:server-isn={reuse_server_isn}:checksum={CHECKSUM}'},
            {'match': 'PACKET_SEND_A_send_*_blind_ATTACKER',
             'packet': True,
             'attacker': True,
             'delivery': 'server',
             'decision': 'protocol-check:{reference}:{name}:seq={SEG_SPAN}:ack={SEG_ACK}:delivery={delivery}:tuple={reuse_four_tuple}:attacker-isn={reuse_attacker_isn}:server-isn={reuse_server_isn}:checksum={CHECKSUM}'},
            {'match': 'PACKET_SEND_A_send_*_ATTACKER',
             'packet': True,
             'attacker': True,
             'delivery': 'server',
             'decision': 'protocol-check:{reference}:{name}:seq={SEG_SPAN}:delivery={delivery}:tuple={reuse_four_tuple}:attacker-isn={reuse_attacker_isn}:server-isn={reuse_server_isn}:checksum={CHECKSUM}'},
            {'match': 'PACKET_SEND_*_SERVER',
             'packet': True,
             'attacker': False,
             'delivery': 'attacker'}],
 'notes': ['Weights are retained from PDF page 5, equation (1), with the modified previous-packet W rule. Wait durations are abstract units; '
           'calibrate before using wall-clock costs.',
           'Reference rules express a configurable ordinary TCP experiment policy. RST aborts and '
           'TTL-only packets depart from it.',
           'W counts identical consecutive attacker packets, ignoring intervening server packets '
           'and internal/wait actions. It applies to ordinary packets too. The first send has W=0.',
           'Four-tuple and ISN colors encode equality across sequential incarnations; no concurrent '
           'old/new sockets or old-ISN serial arithmetic is modeled.',
           'The original decision-label templates are used only when w_mode=decision_history '
           'is explicitly selected, or when replaying an older saved policy.',
           'TTL_SCOPE is an actual CPN packet color; both TTL choices use the same attacker send '
           'transition name. Internal NIDS delivery/expiry is uncharged.'],
 'tracks': {'incarnation': ['INITIAL_CONNECTION_ATTACKER', 'SELECT_CONNECTION_ATTACKER']}}
MAX_COST = 0                         # 0: no per-path cost ceiling.
MAX_PACKETS = 0                      # 0: no packet-count cutoff.
MAX_WAIT_UNITS = 0                   # 0: no modeled-wait cutoff.
MAX_OCCURRENCES = {}                  # No transition-occurrence cutoff.

# Compatibility settings for the retained reference checks only. The current
# generic engine uses accumulated-cost-only Dijkstra queues, with no cost layers
# and no projection helper.
AUTOMATIC_COST_LAYERS = False
PROJECTION_GROUPS = []
MAX_PROJECTED_MARKINGS = 0
MAX_BOUND_ANALYSIS_STATES = 0

# ========================== 3. FIRING COSTS ==============================
DEFAULT_COST = 0                        # Internal processing costs zero.
TRANSITION_COSTS = {}                    # Exact names, e.g. {"Work": 2, "Move": 0}.
PREFIX_COSTS = {"PACKET_SEND_": 1}        # Count packet sends in BOTH directions.
# Legacy static mode: zero-cost transitions are internal. History mode also
# exposes configured waits, independently from packet N and PNPRO rates.

# ===================== 4. RESULTS AND PRESENTATION =======================
RESULTS = HERE / "results"
EXPORT_HTML = True
EXPORT_JSON = True                      # Two ordered packet-sequence JSONL files.
JSON_STYLE = 'auto'                      # auto | tcp | generic; generic nets keep firing records.
JSON_INCLUDE_METADATA = False           # True also preserves symbolic headers/waits/checksums.
JSON_SOURCE_IP = None
JSON_TARGET_IP = None
JSON_SOURCE_PORT = None
JSON_TARGET_PORT = None
JSON_DOMAIN = None
JSON_CONTROL = None
JSON_LABEL = 'TCP_CPN'
JSON_TUPLE_ENDPOINTS = {}                # color -> source_ip/target_ip/source_port/target_port.
JSON_ATTACKER_ISN = None                 # Optional first attacker identity; otherwise runtime chosen.
JSON_ATTACKER_ISNS = {}                  # Optional distinct uint32 values by attacker ISN color.
JSON_CLIENT_WINDOW = 5000
JSON_SERVER_TTL = 64                     # Outgoing server-reaching packet TTL witness.
JSON_NIDS_ONLY_TTL = None                # Supply a calibrated value; None is exported as null.
JSON_IP_ID = 33345
JSON_DATA37_HEX = (b'X' * 37).hex()
JSON_PROJECTED_PAYLOAD_LENGTH = 0        # Explicit witness for projected 0/37 profiles.
COMPACT_RESULTS = True                  # One HTML per result; one manifest; no duplicate graph JSON files.
LIVE_EXPORT = True                      # Finish ALL colors for each final path as soon as it is found.
EXPORT_STAGE_PAGES = False              # Optional partial-goal pages; final full paths only by default.
REUSE_EXPORT_GRAPH = True               # Reuse colored prefixes between completed result pages.
OVERWRITE = True
DIAGRAM_STYLE = "tcp"                   # "tcp" or "generic" (same generic search).
LANE_NAMES = ("Attacker", "Linux server")
MIDDLEBOX_NAME = "NIDS"              # TCP diagrams always show this observation point.
INCARNATION_TRACK = "incarnation"    # Generic HISTORY_COSTS['tracks'] counter for display.
VARIANT_MENU_SIZE = 200              # Dropdown page size; never truncates exported variants.
LEFT_ACTOR_SUFFIX = "_ATTACKER"          # Drawing only; NEVER determines costs.
RIGHT_ACTOR_SUFFIX = "_SERVER"
VARIANTS_PER_BATCH = 20                 # Browser rendering batch; NOT a result limit.

# ==================== 5. INSPECTION AND RESOURCE LIMITS ==================
INSPECT_ONLY = False                    # Print names/marking without searching.
MAX_MARKINGS = 0                        # 0 disables the context cutoff.
MAX_EXPANDED_PREFIXES = 0               # No expansion cutoff.
MAX_QUEUE = 0                           # No queue cutoff.
SEARCH_SECONDS = 0.0                    # No time cutoff.
# Storage/cache budgets never discard search paths or colors. Auto starts in
# RAM, then moves frontier bookkeeping to a temporary SQLite database.
FRONTIER_STORAGE = 'auto'                # Start in RAM; spill exact records to disk when needed.
GRAPH_STORAGE = 'auto'                   # RAM first; stable IDs survive automatic disk migration.
RAM_BUDGET_GB = 40.0                     # Soft process-RAM spill trigger for a 64 GB machine.
GRAPH_CACHE_ENTRIES = 65536              # Decoded rows after a disk spill.
SAFE_K_DOMINANCE = True                  # Exact top-K prefix dominance; does not change requested K.
LAZY_COST_EXPANSION = True               # Schedule actual edge-cost buckets before materializing successors.
CONTRACT_ZERO_COST = True                # Rank decision boundaries; replay every internal firing for HTML.
INDEX_INPUT_GATES = True                 # Check transitions whose required input places are nonempty.
PIPELINE_STAGES = True                   # Share Dijkstra time between stages; do not wait to fill early quotas.
FRONTIER_MEMORY_PAIRS = 0                 # 0: spill by RAM pressure only; optional count trigger, never a cutoff.
SQLITE_CACHE_MB = 128                     # Per frontier after spill; not total process RAM.
RECOMPUTABLE_CACHE_ENTRIES = 32768         # 0 = unbounded recomputable caches.
RECOMPUTABLE_CACHE_ROWS = 524288           # Cache budget per derived table, not a path/color quota.
EXPORT_CACHE_ENTRIES = 1000000            # Keep shared colored prefixes hot across result pages.
EXPORT_CACHE_ROWS = 2000000                # Larger replay cache uses RAM; exact graph can still spill.
# ---------------------------------------------------------------------

from collections import Counter, OrderedDict, defaultdict, deque
from dataclasses import dataclass
from functools import lru_cache
from heapq import heappop, heappush
from itertools import combinations, product
from string import Formatter
from time import perf_counter
import ast
import base64
import csv
import hashlib
import json
import gc
import html
import math
import re
import sys
import sqlite3
import tempfile
import zlib
import os
from contextlib import contextmanager
import xml.etree.ElementTree as ET


class Unsupported(ValueError):
    pass


class RecomputableCache(OrderedDict):
    """Evict only derived values; graph IDs and retained states never use this."""
    def __init__(self, entries=None, rows=None):
        super().__init__()
        self.entries = RECOMPUTABLE_CACHE_ENTRIES if entries is None else entries
        self.limit = RECOMPUTABLE_CACHE_ROWS if rows is None else rows
        self.rows = 0

    @staticmethod
    def units(value):
        return max(1, len(value)) if isinstance(value, (tuple, list, set, frozenset, dict)) else 1

    def __getitem__(self, key):
        value = super().__getitem__(key)
        self.move_to_end(key)
        return value

    def get(self, key, default=None):
        try:
            return self[key]
        except KeyError:
            return default

    def __setitem__(self, key, value):
        if key in self:
            self.rows -= self.units(super().__getitem__(key))
        super().__setitem__(key, value)
        self.move_to_end(key)
        self.rows += self.units(value)
        while len(self) > 1 and ((self.entries and len(self) > self.entries) or (self.limit and self.rows > self.limit)):
            _, old = super().popitem(last=False)
            self.rows -= self.units(old)

    def setdefault(self, key, default=None):
        if key in self:
            return self[key]
        self[key] = default
        return default

    def pop(self, key, default=...):
        if key not in self:
            if default is ...:
                raise KeyError(key)
            return default
        value = super().pop(key)
        self.rows -= self.units(value)
        return value

    def clear(self):
        super().clear()
        self.rows = 0


CONTEXT_FIELDS = ('stage','reference','w_memory','captures','totals','extra_cost','occurrences','tracks','origin_cost','color_history')


def freeze(value):
    return tuple(freeze(x) for x in value) if isinstance(value, list) else value


def pack_value(value):
    # Canonical by VALUE, independent of Python object aliasing or pickle memo IDs.
    return zlib.compress(json.dumps(value,ensure_ascii=True,separators=(',',':')).encode('ascii'),1)


def unpack_value(blob):
    return freeze(json.loads(zlib.decompress(blob)))


class RegistryView:
    """List-compatible random access over disk rows, with bounded decoded caches."""
    def __init__(self, store, kind):
        self.store, self.kind = store, kind

    def __len__(self):
        return self.store.physical_count if self.kind == 'physical' else self.store.count

    def __getitem__(self, index):
        if isinstance(index, slice):
            return [self[i] for i in range(*index.indices(len(self)))]
        if index < 0:
            index += len(self)
        if index < 0 or index >= len(self):
            raise IndexError(index)
        if self.kind == 'physical':
            return self.store.physical(index)
        mid, context = self.store.node(index)
        return context if self.kind == 'contexts' else mid if self.kind == 'mids' else self.store.physical(mid)

    def __iter__(self):
        for i in range(len(self)):
            yield self[i]


class RegistryIds:
    def __init__(self, store, physical=False):
        self.store, self.physical = store, physical

    def __len__(self):
        return self.store.physical_count if self.physical else self.store.count

    def get(self, key, default=None):
        result = self.store.find_physical(key) if self.physical else self.store.find_context(*key)
        return default if result is None else result

    def __contains__(self, key):
        return self.get(key) is not None

    def __getitem__(self, key):
        result = self.get(key)
        if result is None:
            raise KeyError(key)
        return result


def resident_bytes():
    """Current Linux RSS; conservative high-water fallback on other systems."""
    try:
        with open('/proc/self/statm') as stream:
            return int(stream.read().split()[1])*os.sysconf('SC_PAGE_SIZE')
    except (OSError,ValueError,IndexError):
        try:
            import resource
            value=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
            return value if sys.platform=='darwin' else value*1024
        except ImportError:return 0


class MemoryPacketDominance:
    """The same bounded-W proof as the disk registry, with RAM hash lookups."""
    def __init__(self):
        self.groups={};self.word_groups={};self.k=0

    def dominated_same_word(self,mid,c,word):
        base=HistoryContext(c.stage,c.reference,0,c.captures,c.totals,c.extra_cost,c.occurrences,c.tracks,c.origin_cost, color_history=c.color_history)
        key=mid,base,word;record=self.word_groups.get(key)
        if record is None:self.word_groups[key]=(c.w_memory,None);return False
        first,second=record
        if c.w_memory in record:return False
        if second is not None:return True
        self.word_groups[key]=(first,c.w_memory);return False

    def dominated(self, mid, c, word, cost, k, margin):
        self.k=k
        base=HistoryContext(c.stage,c.reference,0,c.captures,c.totals,c.extra_cost,c.occurrences,c.tracks,c.origin_cost, color_history=c.color_history)
        key=mid,base;previous=self.groups.get(key)
        if isinstance(previous,int):return cost>=previous+margin
        if previous is None:previous={};self.groups[key]=previous
        if word not in previous:
            previous[word]=cost
            if len(previous)>=k:self.groups[key]=cost
        return False

    def move_to(self, registry):
        for (mid,context),value in self.groups.items():
            gid=registry.db.execute('INSERT INTO base_groups(mid,context) VALUES(?,?)',
                (mid,registry.context_blob(context))).lastrowid
            if isinstance(value,int):n,kth=self.k,value
            else:
                n,kth=len(value),None
                registry.db.executemany('INSERT INTO base_words VALUES(?,?,?)',
                    ((gid,json.dumps(word,separators=(',',':')),cost) for word,cost in value.items()))
            registry.db.execute('INSERT INTO base_limits VALUES(?,?,?)',(gid,n,kth))
        for (mid,context,word),(first,second) in self.word_groups.items():
            gid=registry.base_group(mid,context)
            registry.db.execute('INSERT INTO word_memory VALUES(?,?,?,?)',
                (gid,json.dumps(word,separators=(',',':')),first,second))
        self.groups.clear()
        self.word_groups.clear()


class SQLiteRegistry:
    """Stable state IDs and reverse interning indexes live on disk, not in RAM."""
    def __init__(self, directory):
        Path(directory).mkdir(parents=True,exist_ok=True)
        f=tempfile.NamedTemporaryFile(prefix='registry_',suffix='.sqlite3',dir=directory,delete=False)
        self.path=Path(f.name);f.close()
        self.db=sqlite3.connect(str(self.path))
        self.db.execute('PRAGMA journal_mode=OFF');self.db.execute('PRAGMA synchronous=OFF')
        self.db.execute('PRAGMA mmap_size=0');self.db.execute('PRAGMA cache_size='+str(-SQLITE_CACHE_MB*1024))
        self.db.executescript('''CREATE TABLE physical(id INTEGER PRIMARY KEY,value BLOB UNIQUE NOT NULL);
            CREATE TABLE nodes(id INTEGER PRIMARY KEY,mid INTEGER NOT NULL,context BLOB NOT NULL,UNIQUE(mid,context));
            CREATE TABLE base_groups(id INTEGER PRIMARY KEY,mid INTEGER,context BLOB,UNIQUE(mid,context));
            CREATE TABLE base_words(gid INTEGER,word TEXT,cost INTEGER,PRIMARY KEY(gid,word)) WITHOUT ROWID;
            CREATE TABLE word_memory(gid INTEGER,word TEXT,first INTEGER,second INTEGER,PRIMARY KEY(gid,word)) WITHOUT ROWID;
            CREATE TABLE base_limits(gid INTEGER PRIMARY KEY,n INTEGER,kth INTEGER);''')
        self.count=self.physical_count=0
        self.closed=False
        self.physical_cache=RecomputableCache(GRAPH_CACHE_ENTRIES,0)
        self.physical_lookup=RecomputableCache(GRAPH_CACHE_ENTRIES,0)
        self.node_cache=RecomputableCache(GRAPH_CACHE_ENTRIES,0)
        self.node_lookup=RecomputableCache(GRAPH_CACHE_ENTRIES,0)
        self.context_blobs=RecomputableCache(GRAPH_CACHE_ENTRIES,0)
        self.base_cache=RecomputableCache(GRAPH_CACHE_ENTRIES,0)
        self.base_limits=RecomputableCache(GRAPH_CACHE_ENTRIES,0)
        self.word_memory_cache=RecomputableCache(GRAPH_CACHE_ENTRIES,0)

    def context_blob(self, context):
        blob=self.context_blobs.get(context)
        if blob is None:
            blob=pack_value(tuple(getattr(context,n) for n in CONTEXT_FIELDS))
            self.context_blobs[context]=blob
        return blob

    def find_physical(self, state):
        result=self.physical_lookup.get(state)
        if result is None:
            row=self.db.execute('SELECT id FROM physical WHERE value=?',(pack_value(state),)).fetchone()
            result=None if row is None else row[0]
            if result is not None:self.physical_lookup[state]=result
        return result

    def find_context(self, mid, context):
        result=self.node_lookup.get((mid,context))
        if result is None:
            row=self.db.execute('SELECT id FROM nodes WHERE mid=? AND context=?',(mid,self.context_blob(context))).fetchone()
            result=None if row is None else row[0]
            if result is not None:self.node_lookup[mid,context]=result
        return result

    def intern(self, state, context, max_markings=0):
        mid=self.find_physical(state)
        if mid is None:
            mid=self.physical_count
            self.db.execute('INSERT INTO physical VALUES(?,?)',(mid,pack_value(state)))
            self.physical_count+=1;self.physical_lookup[state]=mid;self.physical_cache[mid]=state
        sid=self.find_context(mid,context)
        if sid is None:
            if max_markings and self.count>=max_markings:raise BudgetReached('marking_limit')
            sid=self.count
            self.db.execute('INSERT INTO nodes VALUES(?,?,?)',(sid,mid,self.context_blob(context)))
            self.count+=1;self.node_lookup[mid,context]=sid;self.node_cache[sid]=(mid,context)
        return sid

    def physical(self, mid):
        value=self.physical_cache.get(mid)
        if value is None:
            row=self.db.execute('SELECT value FROM physical WHERE id=?',(mid,)).fetchone()
            if row is None:raise IndexError(mid)
            value=unpack_value(row[0]);self.physical_cache[mid]=value
        return value

    def node(self, sid):
        value=self.node_cache.get(sid)
        if value is None:
            row=self.db.execute('SELECT mid,context FROM nodes WHERE id=?',(sid,)).fetchone()
            if row is None:raise IndexError(sid)
            value=(row[0],HistoryContext(*unpack_value(row[1])));self.node_cache[sid]=value
        return value

    def reset(self):
        self.db.execute('DELETE FROM nodes');self.db.execute('DELETE FROM physical')
        self.reset_dominance()
        self.count=self.physical_count=0
        for cache in (self.physical_cache,self.physical_lookup,self.node_cache,self.node_lookup,self.context_blobs):cache.clear()

    def reset_dominance(self):
        for table in ('base_words','word_memory','base_limits','base_groups'):self.db.execute('DELETE FROM '+table)
        self.base_cache.clear();self.base_limits.clear()
        self.word_memory_cache.clear()

    def base_group(self,mid,c):
        base=HistoryContext(c.stage,c.reference,0,c.captures,c.totals,c.extra_cost,c.occurrences,c.tracks,c.origin_cost, color_history=c.color_history)
        key=mid,base;gid=self.base_cache.get(key)
        if gid is None:
            blob=self.context_blob(base)
            row=self.db.execute('SELECT id FROM base_groups WHERE mid=? AND context=?',(mid,blob)).fetchone()
            gid=row[0] if row else self.db.execute('INSERT INTO base_groups(mid,context) VALUES(?,?)',(mid,blob)).lastrowid
            self.base_cache[key]=gid
        return gid

    def dominated_same_word(self,sid,word):
        mid,c=self.node(sid);gid=self.base_group(mid,c);key=gid,word
        record=self.word_memory_cache.get(key)
        if record is None:
            record=self.db.execute('SELECT first,second FROM word_memory WHERE gid=? AND word=?',
                (gid,json.dumps(word,separators=(',',':')))).fetchone()
        if record is None:
            record=(c.w_memory,None)
            self.db.execute('INSERT INTO word_memory VALUES(?,?,?,NULL)',
                (gid,json.dumps(word,separators=(',',':')),c.w_memory))
        else:
            first,second=record
            if c.w_memory in record:return False
            if second is not None:return True
            record=(first,c.w_memory)
            self.db.execute('UPDATE word_memory SET second=? WHERE gid=? AND word=?',
                (c.w_memory,gid,json.dumps(word,separators=(',',':'))))
        self.word_memory_cache[key]=record;return False

    def dominated_last_packet(self, sid, word, cost, k, margin):
        mid,c=self.node(sid);gid=self.base_group(mid,c)
        limit=self.base_limits.get(gid)
        if limit is None:
            row=self.db.execute('SELECT n,kth FROM base_limits WHERE gid=?',(gid,)).fetchone()
            limit=(0,None) if row is None else row
        n,kth=limit
        if kth is not None:
            self.base_limits[gid]=limit
            return cost>=kth+margin
        added=self.db.execute('INSERT OR IGNORE INTO base_words VALUES(?,?,?)',
            (gid,json.dumps(word,separators=(',',':')),cost)).rowcount
        if added:
            n+=1;kth=cost if n>=k else None
            self.db.execute('INSERT OR REPLACE INTO base_limits VALUES(?,?,?)',(gid,n,kth))
        self.base_limits[gid]=(n,kth)
        return False

    def close(self):
        if not self.closed:
            self.db.close();self.path.unlink(missing_ok=True);self.closed=True


class StageLedger:
    """Stream colored endpoint snapshots and next-stage seed IDs through disk."""
    def __init__(self, directory):
        Path(directory).mkdir(parents=True,exist_ok=True)
        f=tempfile.NamedTemporaryFile(prefix='handoff_',suffix='.sqlite3',dir=directory,delete=False)
        self.path=Path(f.name);f.close();self.db=sqlite3.connect(str(self.path))
        self.db.execute('PRAGMA journal_mode=OFF');self.db.execute('PRAGMA synchronous=OFF')
        self.db.execute('PRAGMA temp_store=FILE');self.db.execute('PRAGMA cache_size=-4096')
        self.db.executescript('''CREATE TABLE words(id INTEGER PRIMARY KEY,value TEXT UNIQUE);
            CREATE TABLE seeds(word INTEGER,sid INTEGER,cost INTEGER,PRIMARY KEY(word,sid)) WITHOUT ROWID;
            CREATE TABLE snapshots(word INTEGER,cost INTEGER,value BLOB);''')
        self.words=RecomputableCache(256,0);self.closed=False

    def word_id(self, word):
        word=tuple(word);wid=self.words.get(word)
        if wid is None:
            value=json.dumps(word,separators=(',',':'))
            row=self.db.execute('SELECT id FROM words WHERE value=?',(value,)).fetchone()
            wid=row[0] if row else self.db.execute('INSERT INTO words(value) VALUES(?)',(value,)).lastrowid
            self.words[word]=wid
        return wid

    def __len__(self):
        return self.db.execute('SELECT COUNT(*) FROM words').fetchone()[0]

    def add_seed(self, word, cost, sid):
        wid=self.word_id(word)
        self.db.execute('INSERT OR IGNORE INTO seeds VALUES(?,?,?)',(wid,sid,cost))
        self.db.execute('UPDATE seeds SET cost=MIN(cost,?) WHERE word=? AND sid=?',(cost,wid,sid))

    def get(self, word, default=()):
        row=self.db.execute('SELECT id FROM words WHERE value=?',(json.dumps(tuple(word),separators=(',',':')),)).fetchone()
        if row is None:return iter(default)
        def batches():
            last=None;ids=[]
            for cost,sid in self.db.execute('SELECT cost,sid FROM seeds WHERE word=? ORDER BY cost,sid',(row[0],)):
                if ids and (cost!=last or len(ids)>=512):yield last,ids;ids=[]
                last=cost;ids.append(sid)
            if ids:yield last,ids
        return batches()

    def groups(self):
        for value, in self.db.execute('SELECT value FROM words ORDER BY value'):
            word=tuple(json.loads(value))
            for cost,seeds in self.get(word):yield cost,word,seeds

    def add_snapshot(self, word, cost, record):
        state,context,payload=record[:3]
        data=(state,tuple(getattr(context,n) for n in CONTEXT_FIELDS),payload)
        self.db.execute('INSERT INTO snapshots VALUES(?,?,?)',(self.word_id(word),cost,pack_value(data)))

    def snapshot_rows(self):
        for word,cost,blob in self.db.execute('SELECT w.value,s.cost,s.value FROM snapshots s JOIN words w ON w.id=s.word'):
            state,fields,payload=unpack_value(blob)
            yield tuple(json.loads(word)),cost,(state,HistoryContext(*fields),payload)

    def close(self):
        if not self.closed:
            self.db.close();self.path.unlink(missing_ok=True);self.closed=True


class MemoryFrontier:
    """Reference priority queue and exact (word, state) dominance records."""
    def __init__(self, max_queue=0, k=0):
        self.heap, self.pending, self.best, self.settled = [], {}, {}, set()
        self.max_queue, self.dominated = max_queue, 0
        self.k,self.visits,self.pruned=k,{},0

    def __len__(self):
        return len(self.heap)

    @property
    def pairs(self):
        return len(self.best)

    def push(self, cost, word, seeds):
        useful = set()
        for sid in seeds:
            if self.k and self.visits.get(sid,0)>=self.k:
                self.pruned+=1;continue
            previous = self.best.get((word, sid))
            if previous is not None and previous <= cost:
                self.dominated += 1
                continue
            self.best[word, sid] = cost
            useful.add(sid)
        if not useful:
            return
        key = cost, word
        if key not in self.pending:
            if self.max_queue and len(self.heap) >= self.max_queue:
                raise BudgetReached('queue_limit')
            self.pending[key] = set()
            heappush(self.heap, key)
        self.pending[key].update(useful)

    def pop(self):
        cost, word = heappop(self.heap)
        seeds = frozenset(s for s in self.pending.pop((cost, word)) if self.best[word, s] == cost)
        return cost, word, seeds

    def settle(self, cost, word, closed):
        subset = set()
        for sid in closed:
            key = word, sid
            if key in self.settled or self.best.get(key, math.inf) < cost:
                continue
            self.best[key] = cost
            self.settled.add(key)
            if self.k:
                n=self.visits.get(sid,0)
                if n>=self.k:
                    self.pruned+=1;continue
                self.visits[sid]=n+1
            subset.add(sid)
        return subset

    def close(self):
        self.heap.clear();self.pending.clear();self.best.clear();self.settled.clear();self.visits.clear()

    def unvisit(self, sids):
        if self.k:
            for sid in sids:self.visits[sid]-=1


class SQLiteFrontier:
    """Same queue/dominance semantics on disk; words use a parent/label trie.

    The database is disposable working storage, not a resumable checkpoint.
    Temporary SQL sets and the page cache are kept out of an unbounded Python
    dictionary. Lexicographic BLOB keys preserve the memory queue's tie order.
    """
    def __init__(self, directory, max_queue=0, k=0):
        directory = Path(directory)
        directory.mkdir(parents=True, exist_ok=True)
        handle = tempfile.NamedTemporaryFile(prefix='frontier_', suffix='.sqlite3', dir=directory, delete=False)
        self.path = Path(handle.name)
        handle.close()
        self.db = sqlite3.connect(str(self.path))
        self.db.execute('PRAGMA journal_mode=OFF')
        self.db.execute('PRAGMA synchronous=OFF')
        self.db.execute('PRAGMA temp_store=FILE')
        self.db.execute('PRAGMA mmap_size=0')
        self.db.execute(f'PRAGMA cache_size=-{max(1, SQLITE_CACHE_MB)*1024}')
        self.db.executescript('''
            CREATE TABLE labels(id INTEGER PRIMARY KEY, value TEXT UNIQUE NOT NULL);
            CREATE TABLE words(id INTEGER PRIMARY KEY, parent INTEGER, label INTEGER, sort_key BLOB NOT NULL,
                               UNIQUE(parent,label));
            INSERT INTO words VALUES(0,NULL,NULL,x'');
            CREATE TABLE pairs(word_id INTEGER, state_id INTEGER, cost INTEGER, settled INTEGER, pending INTEGER,
                               PRIMARY KEY(word_id,state_id)) WITHOUT ROWID;
            CREATE TABLE queue(cost INTEGER, sort_key BLOB, word_id INTEGER,
                               PRIMARY KEY(cost,sort_key)) WITHOUT ROWID;
            CREATE TEMP TABLE candidates(state_id INTEGER PRIMARY KEY);
            CREATE TABLE visits(state_id INTEGER PRIMARY KEY,n INTEGER NOT NULL);
        ''')
        self.words = RecomputableCache(entries=4096, rows=0)
        self.words[()] = (0, b'')
        self.max_queue, self.dominated, self.size, self._pairs = max_queue, 0, 0, 0
        self.k,self.pruned=k,0

    def __len__(self):
        return self.size

    @property
    def pairs(self):
        return self._pairs

    def word(self, word):
        cached = self.words.get(word)
        if cached is not None:
            return cached
        prefix, parent, key = (), 0, b''
        for label in word:
            prefix += (label,)
            cached = self.words.get(prefix)
            if cached is not None:
                parent, key = cached
                continue
            if '\0' in label:
                raise ValueError('PNPRO visible labels cannot contain a NUL character.')
            found = self.db.execute('SELECT id FROM labels WHERE value=?', (label,)).fetchone()
            lid = found[0] if found else self.db.execute('INSERT INTO labels(value) VALUES(?)', (label,)).lastrowid
            key += label.encode('utf-8') + b'\0'
            found = self.db.execute('SELECT id FROM words WHERE parent=? AND label=?', (parent, lid)).fetchone()
            parent = found[0] if found else self.db.execute(
                'INSERT INTO words(parent,label,sort_key) VALUES(?,?,?)', (parent, lid, key)).lastrowid
            self.words[prefix] = (parent, key)
        return parent, key

    def candidates(self, seeds):
        self.db.execute('DELETE FROM candidates')
        self.db.executemany('INSERT OR IGNORE INTO candidates VALUES(?)', ((sid,) for sid in seeds))
        return self.db.execute('SELECT COUNT(*) FROM candidates').fetchone()[0]

    def push(self, cost, word, seeds):
        wid, key = self.word(word)
        total = self.candidates(seeds)
        if self.k:
            self.pruned+=self.db.execute('''DELETE FROM candidates WHERE EXISTS
                (SELECT 1 FROM visits v WHERE v.state_id=candidates.state_id AND v.n>=?)''',(self.k,)).rowcount
            total=self.db.execute('SELECT COUNT(*) FROM candidates').fetchone()[0]
        useful = self.db.execute('''SELECT COUNT(*) FROM candidates c LEFT JOIN pairs p
            ON p.word_id=? AND p.state_id=c.state_id WHERE p.cost IS NULL OR p.cost>?''', (wid, cost)).fetchone()[0]
        self.dominated += total-useful
        if not useful:
            return
        exists = self.db.execute('SELECT 1 FROM queue WHERE cost=? AND sort_key=?', (cost, key)).fetchone()
        if not exists and self.max_queue and self.size >= self.max_queue:
            raise BudgetReached('queue_limit')
        self.db.execute('''UPDATE pairs SET cost=?,pending=1 WHERE word_id=? AND cost>?
            AND state_id IN (SELECT state_id FROM candidates)''', (cost, wid, cost))
        added = self.db.execute('''INSERT OR IGNORE INTO pairs
            SELECT ?,state_id,?,0,1 FROM candidates''', (wid, cost)).rowcount
        self._pairs += added
        if not exists:
            self.db.execute('INSERT INTO queue VALUES(?,?,?)', (cost, key, wid))
            self.size += 1

    def pop(self):
        cost, key, wid = self.db.execute('SELECT cost,sort_key,word_id FROM queue ORDER BY cost,sort_key LIMIT 1').fetchone()
        self.db.execute('DELETE FROM queue WHERE cost=? AND sort_key=?', (cost, key))
        self.size -= 1
        seeds = frozenset(s for s, in self.db.execute(
            'SELECT state_id FROM pairs WHERE word_id=? AND cost=? AND pending=1', (wid, cost)))
        self.db.execute('UPDATE pairs SET pending=0 WHERE word_id=? AND cost=?', (wid, cost))
        word = tuple(bytes(key)[:-1].decode('utf-8').split('\0')) if key else ()
        self.words[word] = (wid, key)
        return cost, word, seeds

    def settle(self, cost, word, closed):
        wid, _ = self.word(word)
        self.candidates(closed)
        eligible = {sid for sid, in self.db.execute('''SELECT c.state_id FROM candidates c LEFT JOIN pairs p
            ON p.word_id=? AND p.state_id=c.state_id
            WHERE p.cost IS NULL OR (p.settled=0 AND p.cost>=?)''', (wid, cost))}
        subset=eligible
        if self.k:
            capped={sid for sid, in self.db.execute('''SELECT c.state_id FROM candidates c JOIN visits v
                ON v.state_id=c.state_id WHERE v.n>=?''',(self.k,))}
            subset=eligible-capped;self.pruned+=len(eligible)-len(subset)
        self.db.execute('''UPDATE pairs SET cost=?,settled=1,pending=0 WHERE word_id=? AND settled=0 AND cost>=?
            AND state_id IN (SELECT state_id FROM candidates)''', (cost, wid, cost))
        self._pairs += self.db.execute('''INSERT OR IGNORE INTO pairs
            SELECT ?,state_id,?,1,0 FROM candidates''', (wid, cost)).rowcount
        if self.k:
            self.candidates(subset)
            self.db.execute('UPDATE visits SET n=n+1 WHERE state_id IN (SELECT state_id FROM candidates)')
            self.db.execute('INSERT OR IGNORE INTO visits SELECT state_id,1 FROM candidates')
        return subset

    def import_memory(self, memory):
        self.db.executemany('INSERT INTO pairs VALUES(?,?,?,?,0)',
            ((self.word(word)[0], sid, cost, int((word,sid) in memory.settled))
             for (word,sid),cost in memory.best.items()))
        self._pairs = len(memory.best)
        for (cost, word), seeds in memory.pending.items():
            wid, key = self.word(word)
            self.db.execute('INSERT INTO queue VALUES(?,?,?)', (cost, key, wid))
            self.db.executemany('UPDATE pairs SET pending=1 WHERE word_id=? AND state_id=? AND cost=?',
                               ((wid, sid, cost) for sid in seeds))
        self.size, self.dominated = len(memory.heap), memory.dominated
        self.k,self.pruned=memory.k,memory.pruned
        self.db.executemany('INSERT INTO visits VALUES(?,?)',memory.visits.items())

    def close(self):
        self.db.close()
        self.path.unlink(missing_ok=True)

    def unvisit(self, sids):
        if self.k:
            self.candidates(sids)
            self.db.execute('UPDATE visits SET n=n-1 WHERE state_id IN (SELECT state_id FROM candidates)')


class SearchFrontier:
    """Spill bookkeeping to disk without imposing any path/queue quota."""
    def __init__(self, graph, k=0):
        if FRONTIER_STORAGE not in {'auto', 'memory', 'sqlite'}:
            raise ValueError('FRONTIER_STORAGE must be auto, memory or sqlite.')
        self.graph = graph
        self.directory = getattr(graph, 'work_directory', Path(RESULTS)/'_search_work')
        self.impl = SQLiteFrontier(self.directory, graph.max_queue,k) if FRONTIER_STORAGE == 'sqlite' else MemoryFrontier(graph.max_queue,k)
        self.spills = 0
        self.next_ram_check=0.0

    def __len__(self):
        return len(self.impl)

    def spill(self):
        over_ram=False
        if FRONTIER_STORAGE=='auto' and isinstance(self.impl,MemoryFrontier) and perf_counter()>=self.next_ram_check:
            self.next_ram_check=perf_counter()+1
            over_ram=bool(RAM_BUDGET_GB and resident_bytes()>RAM_BUDGET_GB*1024**3)
        if FRONTIER_STORAGE == 'auto' and isinstance(self.impl, MemoryFrontier) and (
                (FRONTIER_MEMORY_PAIRS and self.impl.pairs > FRONTIER_MEMORY_PAIRS) or over_ram):
            disk = SQLiteFrontier(self.directory, self.graph.max_queue,self.impl.k)
            try:
                disk.import_memory(self.impl)
            except BaseException:
                disk.close()
                raise
            self.impl = disk
            self.spills += 1
            print(f'  {getattr(self.graph,"progress_label","")}Frontier bookkeeping moved to disk: '
                  f'pairs={disk.pairs:,}; queued={len(disk):,}', flush=True)

    def push(self, cost, word, seeds):
        self.impl.push(cost, word, seeds)
        self.spill()

    def pop(self):
        return self.impl.pop()

    def settle(self, cost, word, closed):
        result = self.impl.settle(cost, word, closed)
        graph=self.graph
        if (self.impl.k and isinstance(graph,CompactQueryGraph) and
            graph.w_mode=='previous_attacker_packet' and
            getattr(graph.extension_cost,'__func__',None) is QueryGraph.extension_cost):
            kept,dominated=set(),set()
            for sid in sorted(result):
                goal=graph.is_goal(sid)
                if not goal and not graph.has_charged_choice(graph.states[sid]):continue
                # For one prefix and one otherwise identical state, the two
                # cheapest distinct last-packet memories suffice for EVERY
                # future suffix: its next attacker packet can equal at most
                # one of them. Third memories cannot improve its minimum cost.
                # Full export uses QueryGraph and restores every color.
                if graph.dominated_same_word(sid,word):
                    dominated.add(sid)
                    graph.stats['equivalent_packet_memories']=graph.stats.get('equivalent_packet_memories',0)+1
                elif not goal and graph.dominated_last_packet(sid,word,cost,self.impl.k,graph.weights['W']):
                    dominated.add(sid)
                else:kept.add(sid)
            self.impl.unvisit(dominated)
            self.impl.pruned+=len(dominated)
            graph.stats['bounded_W_dominance_pruned']=graph.stats.get('bounded_W_dominance_pruned',0)+len(dominated)
            result=kept
        self.spill()
        return result

    def details(self):
        return {'frontier_storage': 'sqlite' if isinstance(self.impl, SQLiteFrontier) else 'memory',
                'frontier_pairs': self.impl.pairs, 'frontier_spills': self.spills,
                'safe_k_dominance':bool(self.impl.k),'dominated_later_prefixes':self.impl.pruned,
                'frontier_disk_bytes': self.impl.path.stat().st_size if isinstance(self.impl, SQLiteFrontier) else 0}

    def close(self):
        self.impl.close()


def frontier_progress(frontier):
    """Distinguish actual frontier growth from reusable graph contexts."""
    try:
        import resource
        value = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        peak = value / (1024*1024 if sys.platform == 'darwin' else 1024)
        memory = f'; peak_ram={peak:,.0f}MB'
    except ImportError:
        memory = ''
    mode = 'sqlite' if isinstance(frontier.impl, SQLiteFrontier) else 'memory'
    return f'pairs={frontier.impl.pairs:,}; storage={mode}; pruned={frontier.impl.pruned:,}{memory}'


class BudgetReached(RuntimeError):
    pass


def nonnegative_int(value, label):
    if type(value) is not int or value < 0:
        raise ValueError(f"{label} must be a nonnegative integer.")
    return value


def integer(text, label):
    if not re.fullmatch(r"\d+", str(text).strip()):
        raise Unsupported(f"{label}: expected a constant nonnegative integer, got {text!r}.")
    return int(text)


@dataclass
class Rule:
    name: str
    inputs: tuple                      # (place, ordinary_count OR colored terms)
    outputs: tuple
    inhibitors: tuple                  # Ordinary places only in this version.
    used: tuple
    free: tuple
    choices: tuple
    guard: object
    priority: int                      # EXP=0; immediate priorities >0.
    cost: int
    reads: tuple = ()                  # Every place consulted by this firing.
    writes: tuple = ()                 # Every place that may be changed.


@dataclass(frozen=True, slots=True)
class Edge:
    target: int
    action: str                        # Exact transition + colored binding.
    cost: int
    label: str | None


class Model:
    """Discrete PNPRO subset, without application-specific names or rules.

    Full markings are tuples of ints. An ordinary int is a token count; a
    colored int indexes an immutable MULTISET in that place's intern table.
    Thus colored places can contain multiple colors and token multiplicities.
    """
    def __init__(self, filename, page=None, default_cost=1, costs=None, prefixes=None,
                 identity="transitions", variant_classes=()):
        self.path = Path(filename).expanduser().resolve()
        pages = ET.parse(self.path).getroot().findall("gspn")
        selected = [g for g in pages if g.get("name") == page] if page else pages
        if len(selected) != 1:
            raise ValueError("Select PAGE from: " + ", ".join(g.get("name", "?") for g in pages))
        net = selected[0]
        self.page = net.get("name")
        nodes = list(net.find("nodes"))
        supported = {"place", "transition", "color-class", "color-var", "text-box"}
        for node in nodes:
            if node.tag not in supported:
                raise Unsupported(f"Unsupported node {node.tag!r}: {node.get('name')}")
        named = [n.get("name") for n in nodes if n.tag != "text-box"]
        if None in named or len(set(named)) != len(named):
            raise ValueError("Every semantic node must have a unique name.")
        self.places = [n for n in nodes if n.tag == "place"]
        self.names = [p.get("name") for p in self.places]
        self.index = {name: i for i, name in enumerate(self.names)}
        for place in self.places:
            if place.get("type", "DISCRETE") != "DISCRETE":
                raise Unsupported("Continuous place: " + place.get("name"))
        definitions = {n.get("name"): n.get("definition", "").strip()
                       for n in nodes if n.tag == "color-class"}
        self.classes = {}
        for name, definition in definitions.items():
            if re.fullmatch(r"\{\s*[A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*\s*\}", definition):
                self.classes[name] = tuple(c.strip() for c in definition[1:-1].split(","))
            elif not re.fullmatch(r"[A-Za-z_]\w*(?:\s*\*\s*[A-Za-z_]\w*)+", definition):
                raise Unsupported("Use explicit finite enum colors/products; unsupported class: " + name)
        self.dimensions = {}
        def dimensions(name, visiting=()):
            if name in visiting or name not in definitions:
                raise ValueError("Unknown/cyclic color domain: " + name)
            if name not in self.dimensions:
                self.dimensions[name] = (name,) if name in self.classes else tuple(
                    c for part in definitions[name].split("*") for c in dimensions(part.strip(), visiting + (name,)))
            return self.dimensions[name]
        for name in definitions:
            dimensions(name)
        colors = sorted(c for values in self.classes.values() for c in values)
        if len(colors) != len(set(colors)):
            raise Unsupported("Scalar color constants must have distinct names.")
        self.color_ids = {name: i + 1 for i, name in enumerate(colors)}
        self.color_names = {v: k for k, v in self.color_ids.items()}
        variable_domains = {n.get("name"): n.get("domain") for n in nodes if n.tag == "color-var"}
        if any(d not in self.classes for d in variable_domains.values()):
            raise Unsupported("Color variables must use scalar enumerated classes.")
        self.variables = sorted(variable_domains)
        self.var_ids = {v: i for i, v in enumerate(self.variables)}
        if set(self.variables) & set(colors):
            raise ValueError("Color variables and constants cannot have the same name.")
        self.variable_domains = variable_domains
        self.domains = [p.get("domain") or None for p in self.places]
        for domain in self.domains:
            if domain and domain not in self.dimensions:
                raise ValueError("Unknown place domain: " + domain)
        self.values = [[()] if d else None for d in self.domains]
        self.value_ids = [{(): 0} if d else None for d in self.domains]
        self.initial = self.read_marking({p.get("name"): p.get("marking", "0") for p in self.places})
        transitions = [n for n in nodes if n.tag == "transition"]
        transition_names = {t.get("name") for t in transitions}
        costs, prefixes = costs or {}, prefixes or {}
        if any(not isinstance(d, dict) for d in (costs, prefixes)):
            raise ValueError("Cost and prefix overrides must be dictionaries.")
        if any(not isinstance(key, str) for d in (costs, prefixes) for key in d):
            raise ValueError("Override keys must be transition names/prefix strings.")
        nonnegative_int(default_cost, "DEFAULT_COST")
        if identity not in {"transitions", "bindings", "classes"}:
            raise ValueError("PATH_IDENTITY must be classes, transitions or bindings.")
        self.identity = identity
        if (not isinstance(variant_classes, (list, tuple)) or
                any(not isinstance(c, str) for c in variant_classes) or
                len(set(variant_classes)) != len(variant_classes)):
            raise ValueError('COLOR_VARIANT_CLASSES must be a list/tuple of distinct class names.')
        if identity == 'classes' and set(variant_classes) - self.dimensions.keys():
            raise ValueError('Unknown COLOR_VARIANT_CLASSES: ' + repr(sorted(set(variant_classes)-self.dimensions.keys())))
        self.variant_classes = tuple(variant_classes) if identity == 'classes' else ()
        self.variant_domains = tuple(dict.fromkeys(d for c in self.variant_classes for d in self.dimensions[c]))
        self.variant_indices = {d:i for i,d in enumerate(self.variant_domains)}
        self.variant_label_cache = RecomputableCache()
        if set(costs) - transition_names:
            raise ValueError("A cost override names a missing transition.")
        for key, value in {**prefixes, **costs}.items():
            nonnegative_int(value, "cost for " + key)
        if any(not prefix for prefix in prefixes):
            raise ValueError("Use DEFAULT_COST instead of an empty cost prefix.")
        arcs = defaultdict(lambda: {"INPUT": [], "OUTPUT": [], "INHIBITOR": []})
        self.arc_count = 0
        for arc in list(net.find("edges")) if net.find("edges") is not None else []:
            kind = arc.get("kind")
            if kind not in {"INPUT", "OUTPUT", "INHIBITOR"}:
                raise Unsupported("Unsupported arc kind: " + str(kind))
            p, t = (arc.get("head"), arc.get("tail")) if kind == "OUTPUT" else (arc.get("tail"), arc.get("head"))
            if p not in self.index or t not in transition_names:
                raise ValueError("Arc must connect a place and transition in its declared direction.")
            i = self.index[p]
            if kind == "INHIBITOR" and self.domains[i]:
                raise Unsupported("Colored inhibitor semantics are unsupported; place: " + p)
            value = self.inscription(arc.get("mult", "1"), i, variables=True)
            if kind == "INHIBITOR" and value < 1:
                raise Unsupported("An ordinary inhibitor threshold must be positive.")
            arcs[t][kind].append((i, value))
            self.arc_count += 1
        self.rules = []
        for node in transitions:
            name, kind = node.get("name"), node.get("type")
            if kind not in {"IMM", "EXP"}:
                raise Unsupported(f"Transition {name}: only IMM and positive constant-rate EXP are supported.")
            try:
                rate = float(node.get("delay", "1.0"))
            except ValueError as exc:
                raise Unsupported("Nonconstant transition weight/rate: " + name) from exc
            if not math.isfinite(rate) or rate <= 0:
                raise Unsupported("Only positive finite constant transition weights/rates: " + name)
            priority = integer(node.get("priority", "1"), "priority of " + name) if kind == "IMM" else 0
            if kind == "IMM" and priority == 0:
                raise Unsupported("Immediate priorities must be positive: " + name)
            if kind == "EXP" and node.get("nservers", "1") not in {"1", "Infinite"}:
                raise Unsupported("Unsupported EXP server expression: " + name)
            rows, used, bound = arcs[name], set(), set()
            merged = {}
            for arc_kind in ("INPUT", "OUTPUT"):
                per_place = {}
                for p, inscription in rows[arc_kind]:
                    if self.domains[p]:
                        per_place.setdefault(p, []).extend(inscription)
                        for coefficient, symbols in inscription:
                            variables_used = {v for variable, v in symbols if variable}
                            used.update(variables_used)
                            if arc_kind == "INPUT" and coefficient:
                                bound.update(variables_used)
                    else:
                        per_place[p] = per_place.get(p, 0) + inscription
                merged[arc_kind] = tuple((p, tuple(v) if isinstance(v, list) else v) for p, v in sorted(per_place.items()))
            guard_text = node.get("guard", "True") or "True"
            used.update(self.var_ids[v] for v in re.findall(r"\b\w+\b", guard_text) if v in self.var_ids)
            free = tuple(sorted(used - bound))
            choices = tuple(tuple(self.color_ids[c] for c in self.classes[variable_domains[self.variables[v]]]) for v in free)
            matches = [p for p in prefixes if name.startswith(p)]
            cost = costs.get(name, prefixes[max(matches, key=len)] if matches else default_cost)
            self.rules.append(Rule(name, merged["INPUT"], merged["OUTPUT"], tuple(rows["INHIBITOR"]),
                                   tuple(sorted(used)), free, choices, self.compile_guard(guard_text), priority, cost))
            rule = self.rules[-1]
            rule.reads = tuple(sorted({p for p, _ in rule.inputs + rule.inhibitors} |
                {self.index[n] for n in re.findall(r"#([A-Za-z_]\w*)", guard_text)} |
                {p for p, _ in rule.outputs if self.domains[p]}))
            rule.writes = tuple(sorted({p for p, _ in rule.inputs + rule.outputs}))
        self.priorities = sorted({r.priority for r in self.rules}, reverse=True)
        self.firing_cache = OrderedDict()
        self.firing_cache_limit = 8192
        self.firing_cache_rows = 0
        self.firing_cache_hits = self.firing_cache_misses = 0
        # A required nonempty input is a necessary enabling condition, for
        # ordinary and colored places. This index never replaces the guards,
        # full multiset matcher, inhibitors or GLOBAL priority check.
        required=[tuple(p for p,value in r.inputs if
            (any(n for n,_ in value) if self.domains[p] else value>0)) for r in self.rules]
        frequency=Counter(p for places in required for p in places)
        gates=[min(places,key=lambda p:(frequency[p],p)) if places else None for places in required]
        self.gate_places=tuple(sorted({p for p in gates if p is not None}))
        gate_bits={p:1<<i for i,p in enumerate(self.gate_places)}
        self.gated_rules=tuple((priority,tuple((0 if gate is None else gate_bits[gate],rule)
            for rule,gate in zip(self.rules,gates) if rule.priority==priority)) for priority in self.priorities)
        self.gate_cache=RecomputableCache(4096,262144)

    def priority_candidates(self,state):
        if not INDEX_INPUT_GATES:
            return tuple((priority,tuple(rule for _,rule in rows)) for priority,rows in self.gated_rules)
        mask=sum(1<<i for i,p in enumerate(self.gate_places) if state[p])
        result=self.gate_cache.get(mask)
        if result is None:
            result=tuple((priority,tuple(rule for bit,rule in rows if not bit or bit&mask))
                         for priority,rows in self.gated_rules)
            self.gate_cache[mask]=result
        return result

    def variant_seed(self, start):
        """Anchor selected colors already present at the saved start marking."""
        groups = [[] for _ in self.variant_domains]
        for p, domain in enumerate(self.domains):
            if domain:
                for token, _ in self.values[p][start[p]]:
                    for scalar, color in zip(self.dimensions[domain], token):
                        if scalar in self.variant_indices:
                            group = groups[self.variant_indices[scalar]]
                            if color not in group:group.append(color)
        return tuple(tuple(group) for group in groups)

    def visible_label(self, action, history):
        """Keep other bindings exact; rename selected colors consistently.

        The mapping is part of the query context, so it survives a physical
        marking merge, a stage handoff, disk spill and full result replay.
        red,red and blue,blue group; red,red and red,blue remain distinct.
        Choosing a class changes grouping, never guards, firings or costs.
        """
        if self.identity != 'classes':
            return (action if self.identity == 'bindings' else action.split(' [',1)[0]), history
        key = action, history
        if key in self.variant_label_cache:return self.variant_label_cache[key]
        groups, bindings = list(history), []
        for variable, color in re.findall(r'(\w+)=<([^>]+)>', action):
            domain = self.variable_domains[variable]
            if domain in self.variant_indices:
                i, value = self.variant_indices[domain], self.color_ids[color]
                if value not in groups[i]:groups[i] += (value,)
                color = f'{domain}:{groups[i].index(value)+1}'
            bindings.append(f'{variable}=<{color}>')
        answer = action.split(' [',1)[0] + ' [' + ', '.join(bindings) + ']', tuple(groups)
        self.variant_label_cache[key] = answer
        return answer

    def inscription(self, text, p, variables=False):
        text = str(text).strip() or "0"
        if not self.domains[p]:
            return integer(text, "ordinary inscription at " + self.names[p])
        if text == "0":
            return ()
        terms = []
        for term in text.split("+"):
            match = re.fullmatch(r"\s*(\d*)\s*<([^<>]+)>\s*", term)
            if not match:
                raise Unsupported("Expected sums such as 2<red> + <x,blue>: " + text)
            coefficient = int(match[1]) if match[1] else 1
            symbols = [s.strip() for s in match[2].split(",")]
            dimensions = self.dimensions[self.domains[p]]
            if len(symbols) != len(dimensions):
                raise ValueError("Tuple arity mismatch in " + self.names[p])
            encoded = []
            for symbol, domain in zip(symbols, dimensions):
                variable = variables and symbol in self.var_ids
                if variable and self.variable_domains[symbol] != domain or not variable and symbol not in self.classes[domain]:
                    raise ValueError("Wrong/unknown tuple color in " + self.names[p] + ": " + symbol)
                encoded.append((bool(variable), self.var_ids[symbol] if variable else self.color_ids[symbol]))
            terms.append((coefficient, tuple(encoded)))
        return tuple(terms)

    @staticmethod
    def evaluate_terms(terms, binding):
        result = Counter()
        for coefficient, symbols in terms:
            if coefficient:
                result[tuple(binding[v] if variable else v for variable, v in symbols)] += coefficient
        return result

    def intern_multiset(self, p, counts):
        value = tuple(sorted((token, n) for token, n in counts.items() if n))
        if value not in self.value_ids[p]:
            self.value_ids[p][value] = len(self.values[p])
            self.values[p].append(value)
        return self.value_ids[p][value]

    def read_marking(self, specification):
        if not isinstance(specification, dict):
            raise ValueError("A marking must be a dictionary of place names to inscriptions.")
        if set(specification) - self.index.keys():
            raise ValueError("Unknown marking place(s): " + ", ".join(sorted(set(specification) - self.index.keys())))
        result = []
        for p, name in enumerate(self.names):
            value = self.inscription(specification.get(name, "0"), p)
            result.append(self.intern_multiset(p, self.evaluate_terms(value, ())) if self.domains[p] else value)
        return tuple(result)

    def compile_guard(self, text):
        text = text.replace("&&", " and ").replace("||", " or ")
        text = re.sub(r"!(?!=)", " not ", text).strip()
        aliases = {}
        def place_reference(match):
            name = match[1]
            if name not in self.index or self.domains[self.index[name]]:
                raise Unsupported("Guard #place references must name ordinary places: " + name)
            alias = "__pnpro_mark_" + str(len(aliases))
            while alias in self.var_ids or alias in self.color_ids or alias in aliases:
                alias += "_"
            aliases[alias] = self.index[name]
            return alias
        tree = ast.parse(re.sub(r"#([A-Za-z_]\w*)", place_reference, text), mode="eval")
        allowed = (ast.Expression, ast.BoolOp, ast.UnaryOp, ast.Compare, ast.Name, ast.Constant, ast.Load,
                   ast.And, ast.Or, ast.Not, ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.USub, ast.UAdd)
        if any(not isinstance(n, allowed) for n in ast.walk(tree)):
            raise Unsupported("Unsupported guard syntax: " + text)
        for n in ast.walk(tree):
            if isinstance(n, ast.Constant) and type(n.value) not in {int, bool}:
                raise Unsupported("Guard constants must be integers or Booleans.")
        color_domains = {color: domain for domain, colors in self.classes.items() for color in colors}
        def expression_type(node):
            if isinstance(node, ast.Constant):
                return "bool" if type(node.value) is bool else "int"
            if isinstance(node, ast.Name):
                if node.id in aliases:
                    return "int"
                if node.id in self.variable_domains:
                    return "color:" + self.variable_domains[node.id]
                if node.id in color_domains:
                    return "color:" + color_domains[node.id]
                raise Unsupported("Unknown guard name: " + node.id)
            if isinstance(node, ast.BoolOp):
                if any(expression_type(n) != "bool" for n in node.values):
                    raise Unsupported("Boolean guard operands must be Boolean.")
                return "bool"
            if isinstance(node, ast.UnaryOp):
                expected = "bool" if isinstance(node.op, ast.Not) else "int"
                if expression_type(node.operand) != expected:
                    raise Unsupported("Wrong unary operand type in guard.")
                return expected
            if isinstance(node, ast.Compare):
                values = [node.left] + node.comparators
                for left, right, operator in zip(values, values[1:], node.ops):
                    kind = expression_type(left)
                    if kind != expression_type(right):
                        raise Unsupported("A guard compares values of different types/classes.")
                    if kind != "int" and not isinstance(operator, (ast.Eq, ast.NotEq)):
                        raise Unsupported("Only integer guards support ordering comparisons.")
                return "bool"
            raise Unsupported("Unsupported guard expression.")
        if expression_type(tree.body) != "bool":
            raise Unsupported("A transition guard must evaluate to Boolean.")
        class Translate(ast.NodeTransformer):
            def visit_Name(_, node):
                if node.id in self.var_ids:
                    return ast.Subscript(ast.Name("b", ast.Load()), ast.Constant(self.var_ids[node.id]), ast.Load())
                if node.id in self.color_ids:
                    return ast.Constant(self.color_ids[node.id])
                if node.id in aliases:
                    return ast.Subscript(ast.Name("s", ast.Load()), ast.Constant(aliases[node.id]), ast.Load())
                raise Unsupported("Unknown guard name: " + node.id)
        function = ast.parse("lambda s,b: True", mode="eval")
        function.body.body = Translate().visit(tree.body)
        return eval(compile(ast.fix_missing_locations(function), "<PNPRO guard>", "eval"), {"__builtins__": {}})

    def _rule_firings(self, state, rule):
        """Reuse a firing only when ALL places it reads have identical values.

        Ordinary output-only places receive cached deltas; colored outputs are
        read dependencies because their old multiset contributes to the result.
        Neither guards, priorities nor bindings are approximated by this cache.
        """
        if (any(not self.domains[p] and state[p] < n for p, n in rule.inputs) or
                any(state[p] >= threshold for p, threshold in rule.inhibitors)):
            return
        key = rule.name, tuple(state[p] for p in rule.reads)
        cached = self.firing_cache.get(key)
        if cached is None:
            self.firing_cache_misses += 1
            cached = []
            for target, action, cost, label in self._uncached_rule_firings(state, rule):
                if cached is not None:
                    changes = tuple((p, target[p] if self.domains[p] else target[p] - state[p])
                                    for p in rule.writes)
                    cached.append((changes, action, cost, label))
                    if len(cached) > 2048:
                        cached = None
                yield target, action, cost, label
            # Cache only fully enumerated rules. A priority probe that stops
            # after one binding cannot accidentally cache a truncated result.
            if cached is not None and self.firing_cache_limit:
                self.firing_cache[key] = tuple(cached)
                self.firing_cache_rows += len(cached)
                while len(self.firing_cache) > self.firing_cache_limit or self.firing_cache_rows > 65536:
                    _, removed = self.firing_cache.popitem(last=False)
                    self.firing_cache_rows -= len(removed)
            return
        else:
            self.firing_cache_hits += 1
            self.firing_cache.move_to_end(key)
        for changes, action, cost, label in cached:
            reached = list(state)
            for p, value in changes:
                reached[p] = value if self.domains[p] else state[p] + value
            yield tuple(reached), action, cost, label

    def _uncached_rule_firings(self, state, rule):
        environments = {(-1,) * len(self.variables)}
        for p, terms in rule.inputs:
            if not self.domains[p]:
                continue
            for coefficient, symbols in terms:
                if not coefficient:
                    continue
                matched = set()
                for binding in environments:
                    for token, available in self.values[p][state[p]]:
                        if available < coefficient:
                            continue
                        candidate, valid = list(binding), True
                        for (variable, symbol), color in zip(symbols, token):
                            if variable:
                                if candidate[symbol] not in {-1, color}:
                                    valid = False
                                candidate[symbol] = color
                            elif symbol != color:
                                valid = False
                        if valid:
                            matched.add(tuple(candidate))
                environments = matched
                if not environments:
                    return
        for environment in sorted(environments):
            for colors in product(*rule.choices):
                binding = list(environment)
                for v, color in zip(rule.free, colors):
                    binding[v] = color
                if not rule.guard(state, binding) or any(state[p] >= threshold for p, threshold in rule.inhibitors):
                    continue
                required = {p: self.evaluate_terms(terms, binding) for p, terms in rule.inputs if self.domains[p]}
                if any(any(dict(self.values[p][state[p]]).get(token, 0) < n for token, n in tokens.items())
                       for p, tokens in required.items()):
                    continue
                reached = list(state)
                changed = {}
                for p, value in rule.inputs:
                    if self.domains[p]:
                        changed[p] = Counter(dict(self.values[p][state[p]]))
                        changed[p].subtract(required[p])
                    else:
                        reached[p] -= value
                for p, value in rule.outputs:
                    if self.domains[p]:
                        if p not in changed:
                            changed[p] = Counter(dict(self.values[p][state[p]]))
                        changed[p].update(self.evaluate_terms(value, binding))
                    else:
                        reached[p] += value
                for p, counts in changed.items():
                    if any(n < 0 for n in counts.values()):
                        raise RuntimeError("Negative colored token count after enabling check.")
                    reached[p] = self.intern_multiset(p, counts)
                values = tuple(binding[v] for v in rule.used)
                action = rule.name + " [" + ", ".join(self.variables[v] + "=<" + self.color_names[c] + ">"
                    for v, c in zip(rule.used, values)) + "]"
                label = (action if self.identity in {"bindings", "classes"} else rule.name) if rule.cost else None
                yield tuple(reached), action, rule.cost, label

    def successors(self, state):
        """SIMULATION: input matching -> guards/inhibitors -> consume -> produce.

        All highest-enabled immediate-priority bindings are possible. EXP can
        fire only when no immediate transition is enabled. Elapsed time and
        probabilities are not search costs; this is explicitly an UNTIMED view.
        """
        for priority,rules in self.priority_candidates(state):
            enabled = False
            for rule in rules:
                for firing in self._rule_firings(state, rule):
                    enabled = True
                    yield firing
            if enabled:
                return

    def selected_successors(self, state, names):
        """Exact subset of successors, preserving GLOBAL immediate priority.

        Probe unselected rules only until priority is known to be enabled;
        enumerate all bindings solely for selected rules. This avoids building
        every possible packet while following mandatory internal processing.
        """
        for priority,rules in self.priority_candidates(state):
            enabled = False
            for rule in rules:
                if rule.name in names:
                    for firing in self._rule_firings(state, rule):
                        enabled = True
                        yield firing
                elif not enabled and next(self._rule_firings(state, rule), None) is not None:
                    enabled = True
            if enabled:
                return

    def pretty(self, state, names=None):
        result = {}
        positions = enumerate(self.names) if names is None else ((self.index[name],name) for name in names)
        for p, name in positions:
            if not self.domains[p]:
                result[name] = str(state[p])
            else:
                terms = [(str(n) if n != 1 else "") + "<" + ",".join(self.color_names[c] for c in token) + ">"
                         for token, n in self.values[p][state[p]]]
                result[name] = " + ".join(terms) or "0"
        return result


class Reachability:
    def __init__(self, model, start, goals, match="contains", empty=(), stable=False,
                 max_markings=0, max_prefixes=0, max_queue=0, seconds=0):
        if match not in {"contains", "exact"} or not isinstance(goals, (list, tuple)) or not goals:
            raise ValueError("Use nonempty GOALS and GOAL_MATCH contains/exact.")
        self.model, self.initial = model, 0
        self.states, self.ids = [start], {start: 0}
        self.cache, self.goal_cache, self.closures, self.moves = (RecomputableCache() for _ in range(4))
        self.patterns = []
        for pattern in goals:
            if not isinstance(pattern, dict) or not pattern:
                raise ValueError("An empty goal dict matches every marking; specify at least one place.")
            checked = model.read_marking(pattern)
            self.patterns.append(tuple((model.index[name], checked[model.index[name]]) for name in pattern))
        if set(empty) - model.index.keys():
            raise ValueError("GOAL_EMPTY_PLACES contains an unknown place.")
        self.empty = tuple(model.index[n] for n in empty)
        self.match, self.stable = match, stable
        self.max_markings, self.max_prefixes, self.max_queue = max_markings, max_prefixes, max_queue
        self.started = self.last_progress = perf_counter()
        self.deadline = self.started + seconds if seconds else None
        self.stats = {"status": "running", "expanded_prefixes": 0, "peak_queue": 1,
                      "lookahead": False, "path_pruning": False, "processes": 1,
                      "algorithm": "Dijkstra / uniform-cost enumeration"}
        self.color_histories = [model.variant_seed(start)]
        if model.identity == 'classes':self.ids = {(start,self.color_histories[0]):0}

    def check(self):
        if self.deadline and perf_counter() >= self.deadline:
            raise BudgetReached("time_limit")

    def intern(self, state, color_history=None):
        key = (state,color_history) if self.model.identity == 'classes' else state
        if key not in self.ids:
            if self.max_markings and len(self.states) >= self.max_markings:
                raise BudgetReached("marking_limit")
            self.ids[key] = len(self.states)
            self.states.append(state)
            self.color_histories.append(color_history)
        return self.ids[key]

    def raw_edges(self, sid):
        self.check()
        if sid not in self.cache:
            edges = []
            for target, action, cost, label in self.model.successors(self.states[sid]):
                history = self.color_histories[sid]
                if cost:label,history = self.model.visible_label(action,history)
                edges.append(Edge(self.intern(target,history),action,cost,label))
            self.cache[sid] = tuple(sorted(edges, key=lambda e: (e.label or "", e.action, e.target)))
        return self.cache[sid]

    def is_goal(self, sid):
        if sid not in self.goal_cache:
            state = self.states[sid]
            def matches(p, expected):
                actual = state[p]
                if self.match == "exact":
                    return actual == expected
                if not self.model.domains[p]:
                    return actual >= expected
                available = dict(self.model.values[p][actual])
                return all(available.get(color, 0) >= n for color, n in self.model.values[p][expected])
            yes = not any(state[p] for p in self.empty) and any(
                all(matches(p, expected) for p, expected in pattern) for pattern in self.patterns)
            self.goal_cache[sid] = bool(yes and (not self.stable or not any(e.cost == 0 for e in self.raw_edges(sid))))
        return self.goal_cache[sid]

    def edges(self, sid):
        return () if self.is_goal(sid) else self.raw_edges(sid)

    def closure(self, seeds):
        """Explore EVERY zero-cost firing; retain every reached whole marking."""
        self.check()
        seeds = frozenset(seeds)
        if seeds not in self.closures:
            reached, todo = set(seeds), list(sorted(seeds))
            while todo:
                self.check()
                for edge in self.edges(todo.pop()):
                    if edge.cost == 0 and edge.target not in reached:
                        reached.add(edge.target)
                        todo.append(edge.target)
            self.closures[seeds] = frozenset(reached)
        return self.closures[seeds]

    def outgoing(self, subset):
        self.check()
        if subset not in self.moves:
            targets = defaultdict(set)
            for sid in sorted(subset):
                for edge in self.edges(sid):
                    if edge.cost:
                        targets[(edge.label, edge.cost)].add(edge.target)
            self.moves[subset] = tuple((label, cost, self.closure(seeds))
                                       for (label, cost), seeds in sorted(targets.items()))
        return self.moves[subset]


# Generic admissible ordered-goal lower bound from verified one-token invariants.
# No endpoint-specific names occur in this class. Configure groups at callsite.
from collections import defaultdict, deque
from fnmatch import fnmatchcase
from heapq import heappop, heappush


class InvariantProjectionBound:
    """Exact shortest distance in an overapproximating PN projection.

    Each selected group must have a structurally verified token-sum invariant
    with initial sum one. A state is represented by the occupied place in each
    group; colored tokens contribute their multiplicity, but their values are
    forgotten. Groups may overlap. Guards, inhibitors and unselected places are
    ignored, so every concrete execution has a projected execution at no larger
    cost. A/W penalties and stability conditions are omitted. Ordered-goal stage
    is retained. Consequently the resulting distance is admissible.

    Setup cost is O(projected reachable states * transitions * goal count), with
    a hard state limit that falls back to h=0 instead of pruning concrete paths.
    Call h(concrete_marking, current_goal_stage). math.inf means a sound dead end
    in the relaxation, assuming the concrete state is reachable from start.
    """

    def __init__(self, model, start, sequence, history, groups, max_states=0):
        self.model = model
        self.sequence = sequence
        self.history = history or {}
        self.history_enabled = bool(history)
        self.projection_bound = None
        self.groups = tuple(tuple(model.index[n] for n in group) for group in groups)
        self.selected = set(p for group in self.groups for p in group)
        self.group_sets = tuple(set(group) for group in self.groups)
        self.disabled = False
        self.distance = {}
        self.info = {'kind': 'verified_one_token_invariant_projection',
                     'groups': [list(group) for group in groups]}
        if any(not group or len(group) != len(set(group)) for group in self.groups):
            raise ValueError('Projection groups must be nonempty and contain no repeated place.')

        def arc_count(p, value):
            return sum(coefficient for coefficient, _ in value) if model.domains[p] else value

        self.effects = []
        for rule in model.rules:
            inputs = {p: arc_count(p, value) for p, value in rule.inputs if p in self.selected}
            outputs = {p: arc_count(p, value) for p, value in rule.outputs if p in self.selected}
            changes = []
            impossible = False
            for group in self.groups:
                consumed = [(p, inputs[p]) for p in group if inputs.get(p, 0)]
                produced = [(p, outputs[p]) for p in group if outputs.get(p, 0)]
                ni, no = sum(n for _, n in consumed), sum(n for _, n in produced)
                if ni != no:
                    raise ValueError('Not a token-sum invariant for transition ' + rule.name)
                if ni > 1:
                    # The proved group total is one, so such a firing is
                    # impossible in every reachable concrete marking.
                    impossible = True
                    break
                changes.append((consumed[0][0], produced[0][0]) if ni else (None, None))
            if not impossible:
                self.effects.append((tuple(changes), self.name_lower_cost(rule.name, rule.cost)))
        # Color/guard variants with the same projected effect and lower cost
        # are indistinguishable in this relaxation.
        cheapest = {}
        for changes, cost in self.effects:
            cheapest[changes] = min(cost, cheapest.get(changes, float('inf')))
        self.effects = tuple(cheapest.items())
        initial = self.project(start)
        projected = [initial]
        ids = {initial: 0}
        graph = []
        while len(graph) < len(projected):
            here = projected[len(graph)]
            successors = {}
            for changes, cost in self.effects:
                if any(source is not None and here[g] != source
                       for g, (source, target) in enumerate(changes)):
                    continue
                after = tuple(target if source is not None else here[g]
                              for g, (source, target) in enumerate(changes))
                # Shared places in overlapping groups must agree. Omitting
                # this check is also sound but produces a larger relaxation.
                if not self.consistent(after):
                    continue
                if after not in ids:
                    if max_states and len(projected) >= max_states:
                        self.disabled = True
                        self.info.update(status='fallback_zero_state_limit', base_states=len(projected))
                        return
                    ids[after] = len(projected)
                    projected.append(after)
                aid = ids[after]
                successors[aid] = min(cost, successors.get(aid, float('inf')))
            graph.append(tuple(successors.items()))
        self.ids = ids
        self.projected = projected
        count = len(sequence)
        reverse = defaultdict(list)
        for sid, here in enumerate(projected):
            for stage in range(count + 1):
                for target, cost in graph[sid]:
                    next_stage = self.advance(projected[target], stage)
                    reverse[(target, next_stage)].append(((sid, stage), cost))
                advanced = self.advance(here, stage)
                if advanced != stage:
                    reverse[(sid, advanced)].append(((sid, stage), 0))
        heap = []
        for sid in range(len(projected)):
            self.distance[sid, count] = 0
            heappush(heap, (0, sid, count))
        while heap:
            cost, sid, stage = heappop(heap)
            if cost != self.distance.get((sid, stage)):
                continue
            for (previous, previous_stage), weight in reverse[sid, stage]:
                candidate = cost + weight
                if candidate < self.distance.get((previous, previous_stage), float('inf')):
                    self.distance[previous, previous_stage] = candidate
                    heappush(heap, (candidate, previous, previous_stage))
        self.info.update(status='ready', base_states=len(projected),
                         projected_edges=sum(map(len, graph)),
                         stage_states=len(projected) * (count + 1),
                         distinct_projected_effects=len(self.effects),
                         initial_lower_bound=self(start, 0))

    def count(self, state, p):
        value = state[p]
        if self.model.domains[p]:
            return sum(n for colors, n in self.model.values[p][value])
        return value

    def project(self, state):
        answer = []
        for group in self.groups:
            counts = [(p, self.count(state, p)) for p in group]
            if sum(n for p, n in counts) != 1:
                raise ValueError('Projection invariant initial/reachable total must be one.')
            answer.append(next(p for p, n in counts if n))
        return tuple(answer)

    def consistent(self, projected):
        for p in self.selected:
            values = [projected[g] == p for g, group in enumerate(self.group_sets) if p in group]
            if values and any(value != values[0] for value in values):
                return False
        return True

    def name_lower_cost(self, name, static_cost=0):
        if not self.history_enabled:
            return static_cost
        defaults = {'packet': any(name.startswith(p) for p in self.history.get('packet_prefixes', ['PACKET_SEND_'])),
                    'wait': 0}
        candidates = []
        unconditional = False
        for rule in self.history.get('events', []):
            if not fnmatchcase(name, rule['match']):
                continue
            event = {**defaults, **rule}
            candidates.append(event)
            if not any(rule.get(key) for key in ('bindings', 'before', 'after')):
                unconditional = True
                break
        if not unconditional:
            candidates.append(defaults)
        weights = self.history.get('weights', {'N': 1, 'A': 1, 'W': 2, 'T': 1})
        return min(weights['N'] * int(bool(event['packet'])) + weights['T'] * event['wait']
                   for event in candidates)

    def pattern_matches(self, projected, pattern, mode):
        # Unselected places and color identities are deliberately forgotten.
        read = self.model.read_marking(pattern)
        for name in pattern:
            p = self.model.index[name]
            if p not in self.selected:
                continue
            if self.model.domains[p]:
                expected = sum(n for colors, n in self.model.values[p][read[p]])
                # A nonempty color condition implies the token count condition,
                # but forgetting the color may produce false positives (safe).
            else:
                expected = read[p]
            actual = int(any(projected[g] == p for g, group in enumerate(self.group_sets) if p in group))
            if (mode == 'exact' and actual != expected) or (mode == 'contains' and actual < expected):
                return False
        return True

    def goal_matches(self, projected, goal):
        goal = {'places': goal} if not ({'places', 'any_of'} & goal.keys()) else goal
        mode = goal.get('match', 'exact')
        if not self.pattern_matches(projected, goal.get('places', {}), mode):
            return False
        if goal.get('any_of') and not any(self.pattern_matches(projected, pattern, mode)
                                          for pattern in goal['any_of']):
            return False
        if not self.pattern_matches(projected, {p: 0 for p in goal.get('empty', [])}, 'exact'):
            return False
        return True

    def advance(self, projected, stage):
        while stage < len(self.sequence) and self.goal_matches(projected, self.sequence[stage]):
            stage += 1
        return stage

    def __call__(self, state, stage):
        if self.disabled:
            return 0
        # All concrete states under this start must have been reached by the
        # overapproximating graph. A new start needs its own heuristic object.
        sid = self.ids.get(self.project(state))
        if sid is None:
            raise ValueError('Concrete projection unreachable from the configured start.')
        return self.distance.get((sid, stage), float('inf'))


# -------------------- Generic ordered/history query --------------------
from fnmatch import fnmatchcase

@dataclass(frozen=True, slots=True)
class HistoryContext:
    stage: int
    reference: str
    w_memory: int                      # One previous-packet ID; legacy mode uses a decision-set ID.
    captures: tuple
    totals: tuple                       # N, A, W, T, fixed integer units.
    extra_cost: int = 0                 # Arbitrary static work in ordered-only mode.
    occurrences: tuple = ()            # Generic transition-occurrence bounds.
    tracks: tuple = ()                 # Unbounded named event counters, not search cutoffs.
    origin_cost: int = 0               # Stage-start full cost; affects local queue distance only.
    color_history: tuple = ()          # Consistent selected-color names across ALL stages.

    @property
    def seen(self):
        """Compatibility alias for older decision-history callers."""
        return self.w_memory

@dataclass(frozen=True, slots=True)
class HistoryEdge:
    target: int
    action: str
    cost: int
    label: str | None
    components: tuple
    ordinary: bool
    decision: str | None
    new_decision: bool


def is_visible(edge):
    return edge.label is not None


class DecisionLiveness:
    """Prove when a captured color can never again have reuse='unknown'.

    If G and H each conserve one token, gate is in G, value is in H, and
    H-{value} is contained in G-{gate}, then gate>=1 implies value has a token.
    Candidate H groups use at most two other G places. Every proposed group
    is checked against the initial marking and EVERY transition. Unsupported
    cases retain history. Only labels impossible under every future event
    template are forgotten; costs and all physical/color variants remain.
    """
    def __init__(self,graph):
        self.proofs,self.patterns,self.live_cache = [],{},{}
        model = graph.model
        groups = graph.projection_bound.groups if graph.projection_bound else ()
        def arc_size(p,value):return sum(n for n,_ in value) if model.domains[p] else value
        def invariant(group):
            total = sum(sum(n for _,n in model.values[p][graph.states[graph.initial][p]]) if model.domains[p]
                        else graph.states[graph.initial][p] for p in group)
            return total==1 and all(sum(arc_size(p,v) for p,v in r.inputs if p in group)==
                sum(arc_size(p,v) for p,v in r.outputs if p in group) for r in model.rules)
        for field,place in graph.capture_places.items():
            value = model.index[place]
            capture_goals = [g for g in graph.sequence if g['capture']]
            if any(field not in g['capture'] for g in capture_goals):
                continue
            for group in groups:
                if value in group:
                    continue
                for gate in group:
                    if model.domains[gate] or not all(g['places'].get(model.names[gate],0)==1 for g in capture_goals):
                        continue
                    others = [p for p in group if p!=gate]
                    found = None
                    for size in range(3):
                        found = next((frozenset((value,)+extra) for extra in combinations(others,size)
                                      if invariant(frozenset((value,)+extra))),None)
                        if found is not None:
                            break
                    if found is not None:
                        self.proofs.append((field,gate,found,frozenset(group)))
        self.graph = graph

    def kept(self,known,label):
        key = known,label
        if key in self.live_cache:
            return self.live_cache[key]
        if known not in self.patterns:
            patterns = set()
            for rule in self.graph.model.rules:
                guaranteed = {field for field,gate,_,_ in self.proofs
                              if field in known and any(p==gate and n>=1 for p,n in rule.inputs if not self.graph.model.domains[p])}
                for event in self.graph.event_candidates[rule.name]:
                    template = event.get('decision')
                    if template is None:
                        continue
                    pieces = []
                    for literal,field,spec,conversion in Formatter().parse(template):
                        pieces.append(re.escape(literal))
                        if field is not None:
                            if field=='name' and not spec and conversion is None:
                                pieces.append(re.escape(rule.name))
                            elif field.startswith('reuse_') and field[6:] in guaranteed and not spec and conversion is None:
                                pieces.append('(?:same|different)')
                            else:
                                pieces.append(r'[\s\S]*')
                    patterns.add(''.join(pieces))
            self.patterns[known] = tuple(re.compile(x) for x in patterns)
        answer = any(pattern.fullmatch(label) for pattern in self.patterns[known])
        self.live_cache[key] = answer
        return answer

    @property
    def info(self):
        return [{'field':f,'gate':self.graph.model.names[g],
                 'value_invariant':[self.graph.model.names[p] for p in sorted(h)],
                 'gate_invariant':[self.graph.model.names[p] for p in sorted(group)]}
                for f,g,h,group in self.proofs]


class QueryGraph(Reachability):
    """Product of marking, goal monitor, ordinary progress and configured W memory.

    Application rules are declarative parameters. No TCP name is interpreted
    here. Every contextual state retains a whole PN marking; no goal resets it.
    Identical contexts share storage; distinct visible words remain separate.
    """
    KEYS = ("N", "A", "W", "T")

    def __init__(self, model, start, sequence, history=None, max_markings=0,
                 max_prefixes=0, max_queue=0, seconds=0, bounds=None):
        if not sequence or not isinstance(sequence, (list, tuple)):
            raise ValueError("GOAL_SEQUENCE must be a nonempty list.")
        self.sequence = []
        for number, goal in enumerate(sequence):
            goal = {"places": goal} if not ({"places", "any_of"} & goal.keys()) else dict(goal)
            goal.setdefault("places", {})
            goal.setdefault("any_of", [])
            if not goal["places"] and not goal["any_of"]:
                raise ValueError("Every ordered goal must name at least one place.")
            if any(not isinstance(p, dict) or not p for p in goal["any_of"]):
                raise ValueError("Goal any_of needs nonempty place patterns.")
            goal.setdefault("label", "Goal " + str(number + 1))
            goal.setdefault("match", "exact")
            goal.setdefault("empty", [])
            goal.setdefault("stable", False)
            goal.setdefault("stable_ignore", [])
            goal.setdefault("capture", {})
            if goal["match"] not in {"exact", "contains"}:
                raise ValueError("Goal match must be exact/contains.")
            if type(goal["stable"]) is not bool:
                raise ValueError("Goal stable must be Boolean.")
            unknown = (set(goal["places"]) | set(goal["empty"]) |
                       set(goal["capture"].values()) |
                       {name for pattern in goal["any_of"] for name in pattern}) - model.index.keys()
            if unknown:
                raise ValueError("Goal references missing places: " + repr(sorted(unknown)))
            model.read_marking(goal["places"])
            for pattern in goal["any_of"]:
                model.read_marking(pattern)
            self.sequence.append(goal)
        final = self.sequence[-1]
        super().__init__(model, start, [final["places"] or final["any_of"][0]], final["match"], (), False,
                         max_markings, max_prefixes, max_queue, seconds)
        self.history = history or {}
        self.history_enabled = bool(history)
        self.projection_bound = None
        self.decision_liveness = None
        self.terminal_history_dead = False
        self.stage_cost_only = False
        self.origin_offsets = {}
        self.contract_ranking_zeros = False
        self.frontier_cache,self.context_pool = RecomputableCache(),{}
        self.charged_cache = RecomputableCache()
        self.completion_ceiling = None
        self.deferred_cost = math.inf
        self.remaining_cache = RecomputableCache()
        self.zero_cache = RecomputableCache()
        self.word_cache = RecomputableCache()
        self.weights = self.history.get("weights", dict(N=1, A=1, W=2, T=1))
        if set(self.weights) != set(self.KEYS):
            raise ValueError("History weights require exactly N, A, W, T.")
        for key in self.KEYS:
            nonnegative_int(self.weights[key], "weight " + key)
        if self.weights["N"] <= 0 or self.weights["T"] <= 0:
            raise ValueError("N and T weights must be positive; use integer fixed units.")
        # Missing w_mode preserves the meaning of older saved result policies.
        # The supplied configuration selects the bounded previous-packet rule.
        self.w_mode = self.history.get('w_mode', 'decision_history')
        if self.w_mode not in {'previous_attacker_packet', 'decision_history'}:
            raise ValueError('w_mode must be previous_attacker_packet or decision_history.')
        self.packet_fields, self.packet_conditionals = (), ()
        self.packet_keys, self.packet_ids = [None], {None: 0}
        self.packet_state_ids = RecomputableCache()
        if self.w_mode == 'previous_attacker_packet':
            fields = self.history.get('repeat_packet_places', [])
            if not isinstance(fields, (list, tuple)) or not fields:
                raise ValueError('Previous-packet W requires repeat_packet_places.')
            if any(name not in model.index for name in fields):
                raise ValueError('repeat_packet_places references a missing place.')
            self.packet_fields = tuple(model.index[name] for name in fields)
            conditions = []
            for rule in self.history.get('repeat_packet_conditionals', []):
                if rule.get('place') not in model.index or not rule.get('when_any'):
                    raise ValueError('A conditional packet field needs a place and when_any patterns.')
                alternatives = []
                for pattern in rule['when_any']:
                    if not isinstance(pattern, dict) or not pattern:
                        raise ValueError('Packet-field conditions must be nonempty marking patterns.')
                    marking = model.read_marking(pattern)
                    alternatives.append(tuple((model.index[n], marking[model.index[n]]) for n in pattern))
                conditions.append((model.index[rule['place']], tuple(alternatives)))
            self.packet_conditionals = tuple(conditions)
        self.events = self.history.get("events", [])
        self.reference_rules = self.history.get("reference", [])
        self.track_rules = self.history.get("tracks", {})
        if not isinstance(self.track_rules, dict):
            raise ValueError("History tracks must map names to transition-pattern lists.")
        self.track_names = tuple(self.track_rules)
        for track, patterns in self.track_rules.items():
            if not isinstance(track, str) or not isinstance(patterns, (list, tuple)) or not patterns:
                raise ValueError("Each track needs a name and nonempty transition-pattern list.")
            if any(not any(fnmatchcase(r.name, pattern) for r in model.rules) for pattern in patterns):
                raise ValueError("A tracking pattern matches no transition: " + track)
        self.track_increments = {r.name: tuple(int(any(fnmatchcase(r.name, pat) for pat in self.track_rules[t]))
            for t in self.track_names) for r in model.rules}
        self.event_candidates = {rule.name: tuple(r for r in self.events if fnmatchcase(rule.name, r["match"]))
                                 for rule in model.rules}
        self.reference_candidates = {rule.name: tuple(r for r in self.reference_rules if fnmatchcase(rule.name, r["match"]))
                                     for rule in model.rules}
        self.internal_names = set()
        self.charged_names = set()
        for rule in model.rules:
            if rule.cost:
                self.charged_names.add(rule.name)
                continue
            if not self.history_enabled:
                self.internal_names.add(rule.name)
                continue
            default = {"packet": any(rule.name.startswith(p) for p in self.history.get("packet_prefixes", ["PACKET_SEND_"])), "wait": 0}
            possible, unconditional = [], False
            for event in self.event_candidates[rule.name]:
                possible.append({**default, **event})
                if not any(event.get(k) for k in ("bindings", "before", "after")):
                    unconditional = True
                    break
            if not unconditional:
                possible.append(default)
            if any(not (e["packet"] or e["wait"]) for e in possible):
                self.internal_names.add(rule.name)
            if any(e['packet'] or e['wait'] for e in possible):
                self.charged_names.add(rule.name)
        self.bounds = {"cost": 0, "packets": 0, "wait": 0, "occurrences": {}, **(bounds or {})}
        if set(self.bounds) != {"cost", "packets", "wait", "occurrences"}:
            raise ValueError("Unknown search bound.")
        for key in ("cost", "packets", "wait"):
            nonnegative_int(self.bounds[key], "bound " + key)
        if not isinstance(self.bounds["occurrences"], dict):
            raise ValueError("Occurrence bounds must map transition patterns to maximum counts.")
        self.occurrence_patterns = tuple(self.bounds["occurrences"])
        for key, value in self.bounds["occurrences"].items():
            nonnegative_int(value, "occurrence bound " + key)
        names = [rule.name for rule in model.rules]
        for pattern in self.occurrence_patterns:
            if not any(fnmatchcase(n, pattern) for n in names):
                raise ValueError("Occurrence bound matches no transition: " + pattern)
        for rule in [*self.events, *self.reference_rules]:
            if not isinstance(rule.get("match"), str) or not any(fnmatchcase(n, rule["match"]) for n in names):
                raise ValueError("Event/reference rule matches no transition: " + repr(rule.get("match")))
            for side in ("before", "after"):
                if rule.get(side):
                    model.read_marking(rule[side])
            if set(rule.get("bindings", {})) - model.var_ids.keys():
                raise ValueError("Event/reference rule names an unknown binding variable.")
            if "wait" in rule:
                nonnegative_int(rule["wait"], "explicit waiting units")
            for key in ("packet", "attacker"):
                if key in rule and type(rule[key]) is not bool:
                    raise ValueError("Event " + key + " must be Boolean.")
            if rule.get("decision") is not None and not isinstance(rule["decision"], str):
                raise ValueError("Decision templates must be strings or None.")
            for variable, expected in rule.get("bindings", {}).items():
                allowed = model.classes[model.variable_domains[variable]]
                values = expected if isinstance(expected, (list, tuple)) else [expected]
                if any(value not in allowed for value in values):
                    raise ValueError("Invalid event/reference binding color for " + variable)
        self.base_cache = RecomputableCache()
        self.selected_base_cache = RecomputableCache()
        self.selection_cache = RecomputableCache()
        self.candidate_cache = RecomputableCache()
        self.action_metadata = RecomputableCache()
        self.reference_cache = RecomputableCache()
        self.decision_cache = RecomputableCache()
        self.decision_ids, self.decision_strings = {}, []
        self.seen_pool, self.seen_ids, self.seen_add_cache = [()], {(): 0}, {}
        self.future_patterns, self.live_seen_cache = RecomputableCache(), RecomputableCache()
        self.totals_pool, self.occurrence_pool, self.track_pool, self.capture_pool = {}, {}, {}, {}
        self.goal_progress_cache = RecomputableCache()
        self.event_reads_marking = {name: any(r.get('before') or r.get('after') for r in rules)
                                   for name, rules in self.event_candidates.items()}
        self.reference_reads_marking = {name: any(r.get('before') or r.get('after') for r in rules)
                                       for name, rules in self.reference_candidates.items()}
        self.pattern_cache = RecomputableCache()
        self.pretty_cache = RecomputableCache()
        self.capture_places = {}
        for goal in self.sequence:
            for field, place in goal["capture"].items():
                previous = self.capture_places.setdefault(field, place)
                if previous != place:
                    raise ValueError("Use a consistent source place for capture field " + field)
        context = HistoryContext(0, self.history.get("reference_initial", "start"), 0, (),
                                 (0, 0, 0, 0), 0, (0,) * len(self.occurrence_patterns), (0,) * len(self.track_names), color_history=model.variant_seed(start))
        context = self.advance(start, context)
        self.states, self.contexts = [start], [context]
        self.physical_states, self.physical_ids, self.state_ids = [start], {start: 0}, [0]
        self.ids = {(0, context): 0}
        self.registry = None
        self.memory_dominance=MemoryPacketDominance()
        self.next_ram_check=perf_counter()+1
        if GRAPH_STORAGE == 'sqlite':
            self.registry = SQLiteRegistry(Path(RESULTS)/'_search_work')
            self.registry.intern(start,context)
            self.bind_registry_views()
        self.stats.update(history_aware=self.history_enabled, ordered_goals=len(sequence), w_mode=self.w_mode,
                          graph_storage=GRAPH_STORAGE,path_pruning=any(self.bounds.values()), bound_rejections=0)

    def bind_registry_views(self):
        self.states=RegistryView(self.registry,'states');self.contexts=RegistryView(self.registry,'contexts')
        self.physical_states=RegistryView(self.registry,'physical');self.state_ids=RegistryView(self.registry,'mids')
        self.ids=RegistryIds(self.registry);self.physical_ids=RegistryIds(self.registry,physical=True)

    def check(self):
        super().check()
        if (GRAPH_STORAGE=='auto' and getattr(self,'registry',None) is None and
                RAM_BUDGET_GB and perf_counter()>=getattr(self,'next_ram_check',math.inf)):
            self.next_ram_check=perf_counter()+1
            if resident_bytes()>RAM_BUDGET_GB*1024**3:
                # Derived caches may be dropped; exact registry records may not.
                for value in vars(self).values():
                    if isinstance(value,RecomputableCache):value.clear()
                gc.collect()
                if resident_bytes()>RAM_BUDGET_GB*.85*1024**3:self.spill_registry()

    def spill_registry(self):
        if self.registry is not None:return
        print(f'  {getattr(self,"progress_label","")}Moving {len(self.states):,} graph states from RAM to disk; no paths discarded.',flush=True)
        registry=SQLiteRegistry(getattr(self,'work_directory',Path(RESULTS)/'_search_work'))
        # Preserve IDs, including every prefix/state reference in both queues.
        self.ids.clear();self.physical_ids.clear()
        for mid,state in enumerate(self.physical_states):
            registry.db.execute('INSERT INTO physical VALUES(?,?)',(mid,pack_value(state)))
        registry.physical_count=len(self.physical_states)
        for sid,(mid,context) in enumerate(zip(self.state_ids,self.contexts)):
            registry.db.execute('INSERT INTO nodes VALUES(?,?,?)',(sid,mid,registry.context_blob(context)))
        registry.count=len(self.states)
        self.memory_dominance.move_to(registry)
        self.registry=registry;self.bind_registry_views()
        gc.collect()
        self.stats['graph_spills']=self.stats.get('graph_spills',0)+1

    def reset_dominance(self):
        self.memory_dominance=MemoryPacketDominance()
        if self.registry is not None:self.registry.reset_dominance()

    def dominated_last_packet(self,sid,word,cost,k,margin):
        if self.registry is not None:return self.registry.dominated_last_packet(sid,word,cost,k,margin)
        return self.memory_dominance.dominated(self.state_ids[sid],self.contexts[sid],word,cost,k,margin)

    def dominated_same_word(self,sid,word):
        if self.registry is not None:return self.registry.dominated_same_word(sid,word)
        return self.memory_dominance.dominated_same_word(self.state_ids[sid],self.contexts[sid],word)

    def reset_registry(self):
        if self.registry is not None:
            self.registry.reset();self.bind_registry_views()
        else:
            self.states,self.contexts,self.physical_states,self.state_ids=[],[],[],[]
            self.ids,self.physical_ids={},{}
        self.origin_offsets={}
        self.memory_dominance=MemoryPacketDominance()
        for cache in (self.cache,self.zero_cache,self.word_cache,self.closures,self.moves):cache.clear()
        if hasattr(self,'successor_templates'):self.successor_templates.clear()

    def close(self):
        registry=getattr(self,'registry',None)
        if registry is not None:registry.close()

    def __del__(self):
        try:self.close()
        except Exception:pass

    def weighted(self, totals):
        n,a,w,t = totals
        return self.weights['N']*n + self.weights['A']*a + self.weights['W']*w + self.weights['T']*t

    def total_cost(self, sid):
        context = self.contexts[sid]
        return self.weighted(context.totals) + context.extra_cost - context.origin_cost

    def full_cost(self, sid):
        context = self.contexts[sid]
        return self.weighted(context.totals) + context.extra_cost + (self.origin_offsets[sid] if self.stage_cost_only else 0)

    def seeds(self):
        return getattr(self,'initial_states',frozenset({self.initial}))

    def prune_inactive_decisions(self, context):
        if context.stage==len(self.sequence) and self.terminal_history_dead:
            seen = 0
        elif self.w_mode == 'previous_attacker_packet':
            return context
        elif self.decision_liveness and context.captures and context.seen:
            previous = dict(context.captures[-1][1])
            known = frozenset(f for f,_,_,_ in self.decision_liveness.proofs if previous.get(f,'0')!='0')
            if not known:
                return context
            kept = tuple(d for d in self.seen_pool[context.seen]
                         if self.decision_liveness.kept(known,self.decision_strings[d]))
            seen = self.seen_ids.get(kept)
            if seen is None:
                seen = len(self.seen_pool)
                self.seen_ids[kept] = seen
                self.seen_pool.append(kept)
        else:
            return context
        return context if seen==context.seen else HistoryContext(context.stage,context.reference,seen,
            context.captures,context.totals,context.extra_cost,context.occurrences,context.tracks,context.origin_cost, color_history=context.color_history)

    def snapshots(self, sids):
        labels = {}
        out = []
        for sid in sorted(sids):
            context = self.contexts[sid]
            if context.seen not in labels:
                labels[context.seen] = (('previous_attacker_packet', self.packet_keys[context.seen])
                    if self.w_mode == 'previous_attacker_packet' else
                    tuple(self.decision_strings[d] for d in self.seen_pool[context.seen]))
            record = (self.states[sid],context,labels[context.seen])
            out.append(record+(self.origin_offsets[sid],) if self.stage_cost_only else record)
        return out

    def snapshot_one(self, sid):
        context=self.contexts[sid]
        payload=(('previous_attacker_packet',self.packet_keys[context.w_memory])
                 if self.w_mode=='previous_attacker_packet' else
                 tuple(self.decision_strings[d] for d in self.seen_pool[context.w_memory]))
        return self.states[sid],context,payload

    def import_snapshot(self, record):
        state,context,payload=record[:3]
        if self.w_mode=='previous_attacker_packet':
            if len(payload)!=2 or payload[0]!='previous_attacker_packet':raise ValueError('Incompatible W snapshot.')
            memory=self.intern_packet(payload[1])
        else:
            memory=0
            for label in payload:
                did=self.decision_ids.get(label)
                if did is None:
                    did=len(self.decision_strings);self.decision_ids[label]=did;self.decision_strings.append(label)
                memory=self.add_seen(memory,did)
        context=HistoryContext(context.stage,context.reference,memory,context.captures,context.totals,
            context.extra_cost,context.occurrences,context.tracks,context.origin_cost, color_history=context.color_history)
        return self.intern_context(state,self.advance(state,context))

    def load_seeds(self, snapshots, reset_origin=False, normalize_counters=False):
        """Import ALL correlated endpoint markings and their exact histories."""
        self.reset_registry()
        if normalize_counters:
            self.stage_cost_only = True
        self.cache.clear();self.zero_cache.clear();self.word_cache.clear()
        self.closures.clear();self.moves.clear()
        imported, seeds, mapped = {},set(),[]
        for record in snapshots:
            state,context,labels = record[:3]
            self.check()
            if labels not in imported:
                seen = 0
                if self.w_mode == 'previous_attacker_packet':
                    if len(labels) != 2 or labels[0] != 'previous_attacker_packet':
                        raise ValueError('Cannot import a different W policy as a previous-packet snapshot.')
                    seen = self.intern_packet(labels[1])
                else:
                    for label in labels:
                        did = self.decision_ids.get(label)
                        if did is None:
                            did = len(self.decision_strings)
                            self.decision_ids[label] = did
                            self.decision_strings.append(label)
                        seen = self.add_seen(seen,did)
                imported[labels] = seen
            origin = self.weighted(context.totals)+context.extra_cost if reset_origin else context.origin_cost
            totals,extra = context.totals,context.extra_cost
            offset = None
            if normalize_counters:
                offset = self.weighted(totals)+extra
                totals,extra,origin = (0,0,0,0),0,0
            elif self.stage_cost_only:
                offset = record[3]
                origin = 0
            copy = HistoryContext(context.stage,context.reference,imported[labels],context.captures,
                totals,extra,context.occurrences,context.tracks,origin, color_history=context.color_history)
            sid = self.intern_context(state,self.prune_inactive_decisions(self.advance(state,copy)))
            if offset is not None:
                self.origin_offsets.setdefault(sid,offset)
            seeds.add(sid)
            mapped.append(sid)
        if not seeds:
            raise ValueError('A stage needs at least one concrete initial context.')
        self.initial_states = frozenset(seeds)
        self.initial = min(seeds)
        self.stats['seed_contexts'] = len(seeds)
        return mapped

    def lower_bound(self, sid):
        return self.projection_bound(self.states[sid], self.contexts[sid].stage) if self.projection_bound else 0

    def defer_completion(self, state, stage, accumulated):
        """A temporary layer filter; it NEVER supplies a Dijkstra queue key."""
        if self.completion_ceiling is None:
            return False
        key = state, stage
        if key not in self.remaining_cache:
            self.remaining_cache[key] = self.mandatory_completion_bound(state, stage)
        minimum = accumulated + self.remaining_cache[key]
        if minimum > self.completion_ceiling:
            if math.isfinite(minimum):
                self.deferred_cost = min(self.deferred_cost, minimum)
            self.stats['temporarily_deferred'] = self.stats.get('temporarily_deferred', 0) + 1
            return True
        return False

    def mandatory_completion_bound(self, state, stage):
        """Strengthen the proved bound through actual uncharged processing.

        Stop at any marking that can send/wait or complete the goal; otherwise
        execute all enabled zero-cost choices in the real CPN. This avoids
        treating a packet already destined to be rejected as a successful TCP
        step. Colors, guards and global priorities are preserved here. An
        optional analysis budget falls back to the weaker bound; zero is unlimited.
        """
        baseline = self.projection_bound(state, stage) if self.projection_bound else 0
        todo, visited, minimum = [(state,stage)], set(), math.inf
        while todo:
            before, old_stage = todo.pop()
            key = before, old_stage
            if key in visited:
                continue
            visited.add(key)
            if MAX_BOUND_ANALYSIS_STATES and len(visited) > MAX_BOUND_ANALYSIS_STATES:
                return baseline
            if key in self.remaining_cache:
                minimum = min(minimum, self.remaining_cache[key])
                continue
            probe = self.advance(before, HistoryContext(old_stage,'',0,(),(0,0,0,0)))
            current_stage = probe.stage
            if current_stage == len(self.sequence):
                minimum = 0
                continue
            # Probe just one enabled charged firing. Avoid enumerating every
            # possible next packet merely to recognize a decision boundary.
            boundary = self.has_charged_choice(before)
            if boundary:
                remaining = self.projection_bound(before,current_stage) if self.projection_bound else 0
                minimum = min(minimum,remaining)
                continue
            for after,action,cost,_ in self.base_edges(before,internal_only=True):
                _,_,event = self.metadata(action,before,after)
                if not (cost or event['packet'] or event['wait']):
                    todo.append((after,current_stage))
        # A global minimum over the visited subgraph is conservative for each
        # visited node. An exhausted zero-only dead end has minimum infinity.
        for key in visited:
            self.remaining_cache.setdefault(key,minimum)
        return max(baseline,minimum)

    def base_edges(self, state, internal_only=False, labels=None):
        self.check()
        if internal_only or labels is not None:
            selection = () if internal_only else tuple(sorted(labels or ()))
            if selection not in self.selection_cache:
                names = self.internal_names | {label.split(' [',1)[0] for label in selection}
                self.selection_cache[selection] = names,tuple(sorted(names))
            names,signature = self.selection_cache[selection]
            key = (state,signature)
            if key not in self.selected_base_cache:
                self.selected_base_cache[key] = tuple(self.model.selected_successors(state, names))
            return self.selected_base_cache[key]
        if state not in self.base_cache:
            self.base_cache[state] = tuple(self.model.successors(state))
        return self.base_cache[state]

    def has_charged_choice(self, state):
        if state not in self.charged_cache:
            found = False
            for after,action,cost,_ in self.model.selected_successors(state,self.charged_names):
                _,_,event = self.metadata(action,state,after)
                if cost or event['packet'] or event['wait']:
                    found = True
                    break
            self.charged_cache[state] = found
        return self.charged_cache[state]

    def matches(self, state, pattern, mode="contains"):
        if not pattern:
            return True
        key = (tuple(sorted((n, str(v)) for n, v in pattern.items())), mode)
        if key not in self.pattern_cache:
            read = self.model.read_marking(pattern)
            self.pattern_cache[key] = tuple((self.model.index[n], read[self.model.index[n]]) for n in pattern)
        for p, expected in self.pattern_cache[key]:
            actual = state[p]
            if mode == "exact":
                if actual != expected:
                    return False
            elif not self.model.domains[p]:
                if actual < expected:
                    return False
            else:
                available = dict(self.model.values[p][actual])
                if any(available.get(color, 0) < n for color, n in self.model.values[p][expected]):
                    return False
        return True

    @staticmethod
    def binding(action):
        return dict(re.findall(r"([A-Za-z_]\w*)=<([A-Za-z_]\w*)>", action))

    def rule_matches(self, rule, name, binding, before, after):
        if not fnmatchcase(name, rule["match"]):
            return False
        for key, expected in rule.get("bindings", {}).items():
            values = expected if isinstance(expected, (list, tuple)) else [expected]
            if binding.get(key) not in values:
                return False
        return (self.matches(before, rule.get("before", {})) and
                self.matches(after, rule.get("after", {})))

    def event(self, name, binding, before, after):
        event = {"packet": any(name.startswith(p) for p in self.history.get("packet_prefixes", ["PACKET_SEND_"])),
                 "attacker": bool(self.history.get("attacker_suffix")) and name.endswith(self.history["attacker_suffix"]),
                 "wait": 0, "decision": None, "delivery": "server"}
        for rule in self.event_candidates[name]:
            if self.rule_matches(rule, name, binding, before, after):
                event.update(rule)
                break
        return event

    def metadata(self, action, before, after):
        name = action.split(' [', 1)[0]
        key = (action, before, after) if self.event_reads_marking[name] else action
        if key not in self.action_metadata:
            binding = self.binding(action)
            event = self.event(name, binding, before, after) if self.history_enabled else {
                'packet':False,'attacker':False,'wait':0,'delivery':'unspecified','decision':None}
            self.action_metadata[key] = (name, binding, event)
        return self.action_metadata[key]

    def classify_reference(self, reference, name, action, binding, before, after):
        key = (reference, action, before, after) if self.reference_reads_marking[name] else (reference, action)
        if key not in self.reference_cache:
            answer = reference, False
            for rule in self.reference_candidates[name]:
                if (rule.get('from','*') in {'*',reference} and
                        self.rule_matches(rule,name,binding,before,after)):
                    answer = rule.get('to',reference), True
                    break
            self.reference_cache[key] = answer
        return self.reference_cache[key]

    def decision_label(self, context, action, name, binding, event, reuse_values):
        template = event.get('decision')
        if template is None:
            return None, None
        reuse = tuple(reuse_values.items())
        key = (context.stage, context.reference, action, event['delivery'], template, reuse)
        if key not in self.decision_cache:
            values = {'stage':str(context.stage),'reference':context.reference,'name':name,
                      'delivery':event['delivery'],**binding,**reuse_values}
            try:
                label = template.format_map(values)
            except KeyError as exc:
                raise ValueError(f'Decision template for {name} has unavailable field {exc.args[0]!r}.') from exc
            did = self.decision_ids.get(label)
            if did is None:
                did = len(self.decision_strings)
                self.decision_ids[label] = did
                self.decision_strings.append(label)
            self.decision_cache[key] = did, self.decision_strings[did]
        return self.decision_cache[key]

    def add_seen(self, history_id, decision_id):
        if decision_id is None:
            return history_id
        key = history_id, decision_id
        if key not in self.seen_add_cache:
            previous = self.seen_pool[history_id]
            if decision_id in previous:
                self.seen_add_cache[key] = history_id
            else:
                value = tuple(sorted((*previous, decision_id)))
                sid = self.seen_ids.get(value)
                if sid is None:
                    sid = len(self.seen_pool)
                    self.seen_ids[value] = sid
                    self.seen_pool.append(value)
                self.seen_add_cache[key] = sid
        return self.seen_add_cache[key]

    def live_seen(self, history_id, suffix):
        """Exact fixed-word replay: forget labels that CANNOT occur again.

        Unknown template fields become unrestricted regex wildcards. This is
        a conservative language check: uncertain labels are retained. It never
        applies to open-ended ranking, whose future word is not known yet.
        """
        if self.w_mode == 'previous_attacker_packet':
            return history_id
        names = frozenset(label.split(' [',1)[0] for label in suffix) | self.internal_names
        key = history_id,names
        if key in self.live_seen_cache:
            return self.live_seen_cache[key]
        if names not in self.future_patterns:
            patterns = set()
            for name in names:
                for event in self.event_candidates[name]:
                    template = event.get('decision')
                    if template is None:
                        continue
                    pieces = []
                    for literal,field,spec,conversion in Formatter().parse(template):
                        pieces.append(re.escape(literal))
                        if field is not None:
                            pieces.append(re.escape(name) if field=='name' and not spec and conversion is None else r'[\s\S]*')
                    patterns.add(''.join(pieces))
            self.future_patterns[names] = tuple(re.compile(pattern) for pattern in sorted(patterns))
        patterns = self.future_patterns[names]
        previous = self.seen_pool[history_id]
        kept = tuple(did for did in previous if any(pattern.fullmatch(self.decision_strings[did]) for pattern in patterns))
        live = self.seen_ids.get(kept)
        if live is None:
            live = len(self.seen_pool)
            self.seen_ids[kept] = live
            self.seen_pool.append(kept)
        self.live_seen_cache[key] = live
        return live

    def advance(self, state, context):
        key = state, context.stage
        if key not in self.goal_progress_cache:
            probe = HistoryContext(context.stage, '', 0, (), (0,0,0,0))
            while probe.stage < len(self.sequence):
                reached = self.advance_one(state, probe)
                if reached.stage == probe.stage:
                    break
                probe = reached
            self.goal_progress_cache[key] = probe.stage, probe.captures
        stage, suffix = self.goal_progress_cache[key]
        if stage == context.stage:
            return context
        captures = context.captures + suffix
        captures = self.capture_pool.setdefault(captures, captures)
        return self.prune_inactive_decisions(HistoryContext(stage,context.reference,context.seen,captures,context.totals,
                              context.extra_cost,context.occurrences,context.tracks,context.origin_cost, color_history=context.color_history))

    def advance_one(self, state, context):
        if context.stage >= len(self.sequence):
            return context
        goal = self.sequence[context.stage]
        if (any(state[self.model.index[n]] for n in goal["empty"]) or
                not self.matches(state, goal["places"], goal["match"]) or
                (goal["any_of"] and not any(self.matches(state, p, goal["match"]) for p in goal["any_of"]))):
            return context
        if goal["stable"]:
            for target, action, cost, label in self.base_edges(state, internal_only=True):
                name = action.split(" [", 1)[0]
                if any(fnmatchcase(name, p) for p in goal["stable_ignore"]):
                    continue
                event = self.event(name, self.binding(action), state, target)
                # Quiescence concerns enabled uncharged internal processing,
                # not an explicit timer or optional next transmitted packet.
                if not ((self.history_enabled and (event["packet"] or event["wait"])) or cost):
                    return context
        captures = context.captures
        if goal["capture"]:
            pretty = self.model.pretty(state,goal['capture'].values())
            values = tuple(sorted((field, pretty[place]) for field, place in goal["capture"].items()))
            captures += ((context.stage, values),)
        return HistoryContext(context.stage + 1, context.reference, context.seen, captures, context.totals,
                              context.extra_cost, context.occurrences, context.tracks,context.origin_cost, color_history=context.color_history)

    def intern_context(self, state, context):
        if self.registry is not None:
            return self.registry.intern(state,context,self.max_markings)
        mid = self.physical_ids.get(state)
        if mid is None:
            mid = len(self.physical_states)
            self.physical_ids[state] = mid
            self.physical_states.append(state)
        key = mid, context
        if key not in self.ids:
            if self.max_markings and len(self.states) >= self.max_markings:
                raise BudgetReached('marking_limit')
            self.ids[key] = len(self.states)
            self.states.append(self.physical_states[mid])
            self.state_ids.append(mid)
            self.contexts.append(context)
        return self.ids[key]

    def compact_context(self, context):
        return context

    def candidate_edges(self, sid, internal_only, labels, direct=None):
        """Share the cheap layer test across histories of the SAME marking.

        Only N/A/T and physical remaining-cost checks are shared here. Decision
        novelty W is still evaluated against each exact history in raw_edges().
        """
        before, context = direct if direct is not None else (self.states[sid],self.contexts[sid])
        source_cost = self.weighted(context.totals)+context.extra_cost-context.origin_cost
        key = (before, context.stage, context.reference, source_cost,
               context.occurrences, internal_only, None if labels is None else tuple(sorted(labels)))
        if key in self.candidate_cache:
            return self.candidate_cache[key]
        candidates = []
        for after, action, static_cost, static_label in self.base_edges(before, internal_only, labels):
            name, binding, event = self.metadata(action, before, after)
            reference, ordinary = self.classify_reference(context.reference,name,action,binding,before,after)
            if self.completion_ceiling is not None:
                occurrences = tuple(value + int(fnmatchcase(name, pattern))
                    for pattern, value in zip(self.occurrence_patterns, context.occurrences))
                if any(value > self.bounds['occurrences'][pattern]
                    for pattern,value in zip(self.occurrence_patterns,occurrences)):
                    continue
                n = int(bool(event['packet']))
                a = int(bool(event['attacker']) and bool(n or event['wait']) and not ordinary)
                minimum = self.weighted((n,a,0,event['wait'])) if self.history_enabled else static_cost
                if self.defer_completion(after, context.stage, source_cost+minimum):
                    continue
            candidates.append((after,action,static_cost,static_label,name,binding,event,reference,ordinary))
        result=tuple(candidates)
        self.candidate_cache[key] = result
        return result

    def intern_packet(self, key):
        """Intern one exact signature; dictionary equality resolves hash collisions."""
        sid = self.packet_ids.get(key)
        if sid is None:
            sid = len(self.packet_keys)
            self.packet_ids[key] = sid
            self.packet_keys.append(key)
        return sid

    def packet_identity(self, after):
        """Fixed configured field vector, read immediately after the actual send.

        For a fixed schema this takes constant work. An integer ID then makes
        equality O(1). Only the last ID is retained per context; no set grows
        with packet count. Relative sequence/ACK colors remain symbolic.
        """
        cached = self.packet_state_ids.get(after)
        if cached is not None:
            return cached
        values = tuple(after[p] for p in self.packet_fields)
        conditional = tuple(after[p] if any(all(after[q] == value for q, value in pattern)
                            for pattern in alternatives) else 0
                            for p, alternatives in self.packet_conditionals)
        sid = self.intern_packet(values + conditional)
        self.packet_state_ids[after] = sid
        return sid

    def extension_cost(self, context, action, name, binding, event, reuse_values, ordinary, static_cost,
                       packet_id=None):
        """Configured edge cost; no comparison with other search branches.

        Packet classification, ordinary progress, decision identity and wait
        units are parameters in HISTORY_COSTS. A server reply counts when its
        own packet-send transition fires. Internal routing never counts twice.
        """
        n = int(bool(event['packet']))
        a = int(bool(event['attacker']) and bool(n or event['wait']) and not ordinary)
        if self.w_mode == 'previous_attacker_packet':
            if n and event['attacker'] and packet_id is None:
                raise ValueError('A previous-packet cost needs the transmitted packet identity.')
            decision_id, decision, new = packet_id, None, False
            w = int(packet_id is not None and context.w_memory != 0 and packet_id == context.w_memory)
        else:
            decision_id, decision = self.decision_label(context,action,name,binding,event,reuse_values)
            new = decision_id is not None and decision_id not in self.seen_pool[context.seen]
            w = int(bool(a) and not new)
        components = n,a,w,event['wait']
        cost = self.weighted(components)
        if not n and not event['wait'] and static_cost:
            if self.history_enabled:
                raise ValueError('History mode needs an event classification for positive-cost work: '+name)
            cost = static_cost
        return cost,components,decision_id,decision,new

    def raw_edges(self, sid, internal_only=False, labels=None, bindings=None, suffix=None, direct=None, cost_filter=None):
        self.check()
        cache = self.zero_cache if internal_only else self.cache if labels is None else self.word_cache
        binding_key = tuple(sorted((k, tuple(v) if isinstance(v, (list, tuple)) else (v,)) for k,v in (bindings or {}).items()))
        cache_key = sid if labels is None else (sid, tuple(sorted(labels)), binding_key, suffix)
        if cost_filter is not None:cache_key=(cache_key,'edge_cost',cost_filter)
        if direct is None and cache_key in cache:
            return cache[cache_key]
        before, context = direct if direct is not None else (self.states[sid],self.contexts[sid])
        source_cost = self.weighted(context.totals)+context.extra_cost-context.origin_cost
        reuse_values = {"reuse_" + field: "unknown" for field in self.capture_places}
        if context.captures and self.w_mode == 'decision_history':
            previous = dict(context.captures[-1][1])
            if before not in self.pretty_cache:
                self.pretty_cache[before] = self.model.pretty(before,self.capture_places.values())
            for field, place in self.capture_places.items():
                current = self.pretty_cache[before][place]
                reuse_values["reuse_" + field] = ("unknown" if current == "0" or previous.get(field, "0") == "0"
                    else "same" if current == previous[field] else "different")
        edges = []
        for (after, action, static_cost, static_label, name, binding, event,
             reference, ordinary) in self.candidate_edges(sid, internal_only, labels,direct):
            visible_event = bool(event["packet"] or event["wait"] or static_label is not None)
            if internal_only and visible_event:
                continue
            expected_label, color_history = (self.model.visible_label(action, context.color_history)
                                             if visible_event else (None, context.color_history))
            if labels is not None and visible_event and expected_label not in labels:
                continue
            if visible_event and bindings and any(binding.get(k) not in (v if isinstance(v, (list, tuple)) else [v]) for k,v in bindings.items()):
                continue
            occurrences = tuple(value + int(fnmatchcase(name, pattern))
                                for pattern, value in zip(self.occurrence_patterns, context.occurrences))
            if any(value > self.bounds["occurrences"][pattern]
                   for pattern, value in zip(self.occurrence_patterns, occurrences)):
                self.stats["bound_rejections"] += 1
                continue
            if self.w_mode == 'previous_attacker_packet':
                # Most bindings cannot belong to this cost bucket even before
                # comparing W. Avoid hashing every packet for cheap buckets.
                if cost_filter is not None and self.history_enabled:
                    n0=int(bool(event['packet']))
                    a0=int(bool(event['attacker']) and bool(n0 or event['wait']) and not ordinary)
                    minimum=self.weighted((n0,a0,0,event['wait']))
                    penalty=self.weights['W'] if n0 and event['attacker'] else 0
                    if cost_filter not in (minimum,minimum+penalty):continue
                packet_id = self.packet_identity(after) if event['packet'] and event['attacker'] else None
                cost,components,decision_id,decision,new = self.extension_cost(
                    context,action,name,binding,event,reuse_values,ordinary,static_cost,packet_id)
            else:
                cost,components,decision_id,decision,new = self.extension_cost(
                    context,action,name,binding,event,reuse_values,ordinary,static_cost)
            if cost_filter is not None and cost!=cost_filter:continue
            n,a,w,_ = components
            visible = bool(n or event["wait"] or static_label is not None)
            extra_cost = context.extra_cost + (cost if not self.history_enabled else 0)
            if visible and cost <= 0:
                raise ValueError("A visible event needs positive cost: " + name)
            if self.defer_completion(after, context.stage, source_cost + cost):
                continue
            totals = tuple(x + y for x, y in zip(context.totals, components))
            if ((self.bounds["cost"] and self.weighted(totals) + extra_cost > self.bounds["cost"]) or
                    (self.bounds["packets"] and totals[0] > self.bounds["packets"]) or
                    (self.bounds["wait"] and totals[3] > self.bounds["wait"])):
                self.stats["bound_rejections"] += 1
                continue
            totals = self.totals_pool.setdefault(totals,totals)
            occurrences = self.occurrence_pool.setdefault(occurrences,occurrences)
            tracks = tuple(a+b for a,b in zip(context.tracks, self.track_increments[name]))
            tracks = self.track_pool.setdefault(tracks,tracks)
            if self.w_mode == 'previous_attacker_packet':
                # Replies, waits, internal processing and goal boundaries
                # preserve the previous ATTACKER packet. Each attacker send
                # replaces it, even when the send was ordinary progress.
                seen = context.w_memory if decision_id is None else decision_id
            else:
                seen = self.add_seen(context.seen,decision_id)
            if suffix is not None and self.w_mode == 'decision_history':
                seen = self.live_seen(seen,suffix[int(visible):])
            reached = HistoryContext(context.stage, reference,
                seen,context.captures,totals,extra_cost,occurrences,tracks,context.origin_cost, color_history=color_history)
            reached = self.advance(after, reached)
            # The verified remaining bound counts N/T and omits A/W. If even
            # one further A cannot fit this temporary cost layer, decision
            # memory cannot affect any completion in the layer. Forget it for
            # ranking only; unrestricted stage-endpoint replay keeps it all.
            if (self.w_mode == 'decision_history' and self.completion_ceiling is not None and self.projection_bound and self.weights['A']>0 and
                    self.weighted(totals)+extra_cost-reached.origin_cost+
                    self.remaining_cache.get((after,reached.stage),self.projection_bound(after,reached.stage))+
                    self.weights['A']>self.completion_ceiling):
                reached = HistoryContext(reached.stage,reached.reference,0,reached.captures,
                    reached.totals,reached.extra_cost,reached.occurrences,reached.tracks,reached.origin_cost, color_history=reached.color_history)
            if self.projection_bound:
                remaining = self.projection_bound(after, reached.stage)
                if math.isinf(remaining) or (self.bounds["cost"] and
                        self.weighted(totals) + extra_cost + remaining > self.bounds["cost"]):
                    self.stats["projection_bound_rejections"] = self.stats.get("projection_bound_rejections", 0) + 1
                    continue
            label = expected_label if visible else None
            if self.contract_ranking_zeros:
                reached = self.compact_context(reached)
                reached = self.context_pool.setdefault(reached,reached)
            if direct is not None:
                edges.append(HistoryEdge((after,reached),action,cost,label,components,ordinary,decision,new))
                continue
            targets = (self.zero_frontiers(after,reached) if self.contract_ranking_zeros and visible
                       and labels is None and bindings is None else ((after,reached),))
            for state,ctx in targets:
                target = self.intern_context(state,ctx)
                if self.stage_cost_only:
                    self.origin_offsets.setdefault(target,self.origin_offsets[sid])
                edges.append(HistoryEdge(target,action,cost,label,components,ordinary,decision,new))
        result = tuple(sorted(edges,key=lambda e:(e.label or '',e.action)))
        if direct is None:
            cache[cache_key] = result
        return result

    def zero_frontiers(self, state, context):
        """Exact zero-cost closure after a ranked send; traces replay normally.

        Keep every reachable goal/visible-choice boundary, including choices
        that coexist with hidden firings. Intermediate packet buffers are not
        stored as search contexts. All PNPRO firings and history updates still
        execute; no packet, wait, guard, color or enabled priority is skipped.
        """
        target_stage=getattr(self,'checkpoint',len(self.sequence))
        root = state,context
        if root in self.frontier_cache:
            return self.frontier_cache[root]
        forced,forced_seen = [],set()
        while root not in self.frontier_cache and root[1].stage<target_stage and not self.has_charged_choice(root[0]):
            if root in forced_seen:
                for key in forced:
                    self.frontier_cache[key] = ()
                return ()
            forced_seen.add(root)
            internal = self.raw_edges(None,internal_only=True,direct=root)
            if len(internal)!=1:
                break
            forced.append(root)
            root = internal[0].target
            if self.max_markings and len(forced)>=self.max_markings:
                raise BudgetReached('marking_limit')
        if root in self.frontier_cache:
            result = self.frontier_cache[root]
            for key in forced:
                self.frontier_cache[key] = result
            return result
        todo,seen,frontier = [root],{root},set()
        while todo:
            self.check()
            before,ctx = todo.pop()
            if (before,ctx) in self.frontier_cache:
                frontier.update(self.frontier_cache[before,ctx])
                continue
            if ctx.stage>=target_stage:
                frontier.add((before,ctx))
                continue
            visible = self.has_charged_choice(before)
            internal = self.raw_edges(None,internal_only=True,direct=(before,ctx))
            if visible:
                frontier.add((before,ctx))
            for edge in internal:
                target = edge.target
                if target not in seen:
                    if self.max_markings and len(seen)>=self.max_markings:
                        raise BudgetReached('marking_limit')
                    seen.add(target);todo.append(target)
        result = tuple(sorted(frontier,key=lambda item:(item[0],repr(item[1]))))
        self.frontier_cache[root] = result
        for key in forced:
            self.frontier_cache[key] = result
        return result

    def is_goal(self, sid):
        return self.contexts[sid].stage == len(self.sequence)

    def closure(self, seeds):
        self.check()
        seeds = frozenset(seeds)
        if seeds not in self.closures:
            reached, todo = set(seeds), list(sorted(seeds))
            while todo:
                self.check()
                sid = todo.pop()
                if self.is_goal(sid):
                    continue
                for edge in self.raw_edges(sid, internal_only=True):
                    if edge.target not in reached:
                        reached.add(edge.target)
                        todo.append(edge.target)
            self.closures[seeds] = frozenset(reached)
        return self.closures[seeds]

    def outgoing(self, subset):
        self.check()
        if subset not in self.moves:
            targets = defaultdict(set)
            for sid in sorted(subset):
                for edge in self.edges(sid):
                    if is_visible(edge):
                        targets[edge.label].add(edge.target)
            self.moves[subset] = tuple((label, frozenset(seeds)) for label, seeds in sorted(targets.items()))
        return self.moves[subset]

    def annotations(self, sid):
        snapshots, previous = [], {}
        for stage, values in self.contexts[sid].captures:
            colors = dict(values)
            reuse = {field: ("unknown" if value == "0" or previous.get(field) == "0" else
                      "first" if field not in previous else "same" if previous[field] == value else "different")
                     for field, value in values}
            snapshots.append({"goal_index": stage, "label": self.sequence[stage]["label"],
                              "colors": colors, "reuse": reuse})
            previous.update(colors)
        return snapshots


class CompactQueryGraph(QueryGraph):
    """Original marking graph plus the information needed for future costs.

    Keys retain the whole marking, ordered-goal index, reference automaton,
    previous-packet W memory and configured resource counters. Incarnation
    captures are reconstructed on export when they do not affect future costs.
    Older saved policies can explicitly retain decision-history semantics.
    Accumulated cost g belongs to the Dijkstra queue, NOT to a node key.
    Display-only incarnation counters are reconstructed by full trace replay.
    Different visible prefixes remain distinct queue words even if they share
    this graph node. Sharing a node never discards a packet-sequence result.
    """
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.terminal_history_dead = True
        self.contract_ranking_zeros = CONTRACT_ZERO_COST
        self.successor_templates = RecomputableCache()
        self.stats.update(compact_cost_context=True, queue_cost_outside_state=True)

    def intern_context(self, state, context):
        return super().intern_context(state,self.compact_context(context))

    def compact_context(self, context):
        # With unbounded packet/wait counts, past N/A/W/T totals do not affect
        # any future edge cost. If those bounds are configured, retain just
        # the counters that affect future eligibility. The total-cost bound
        # is applied to g by dijkstra_ordered_k_paths().
        totals = (context.totals[0] if self.bounds['packets'] else 0, 0, 0,
                  context.totals[3] if self.bounds['wait'] else 0)
        # In this built-in W mode, captures are display data, not future costs
        # or goal predicates. Full QueryGraph replay restores the exact colors.
        captures=(() if self.w_mode=='previous_attacker_packet' and
                  getattr(self.extension_cost,'__func__',None) is QueryGraph.extension_cost else context.captures)
        compact = HistoryContext(context.stage,context.reference,context.seen,captures,
                                 totals,0,context.occurrences,(0,)*len(context.tracks),0, color_history=context.color_history)
        compact = self.prune_inactive_decisions(compact)
        return compact

    def raw_edges(self, sid, internal_only=False, labels=None, bindings=None, suffix=None, direct=None, cost_filter=None):
        """Share exact successor work across different previous-packet IDs.

        For the supplied W rule, previous-packet memory changes only W on an
        attacker send. Such a send replaces that memory. Other transitions
        preserve it. Templates therefore reuse identical attacker targets and
        rebuild only the memory-dependent targets/penalties. Explicit resource
        bounds and custom callbacks use the general, separately verified path.
        """
        bucket_eligible=(sid is not None and not internal_only and
            bindings is None and suffix is None and direct is None and cost_filter is not None and
            self.history_enabled and self.w_mode=='previous_attacker_packet' and not any(self.bounds.values()) and
            getattr(self.extension_cost,'__func__',None) is QueryGraph.extension_cost)
        if bucket_eligible:return self.packet_bucket_edges(sid,cost_filter,labels)
        eligible = (sid is not None and not internal_only and labels is None and
                    bindings is None and suffix is None and direct is None and cost_filter is None and
                    self.history_enabled and self.w_mode == 'previous_attacker_packet' and
                    not self.contract_ranking_zeros and not any(self.bounds.values()) and
                    getattr(self.extension_cost, '__func__', None) is QueryGraph.extension_cost)
        if not eligible:
            return super().raw_edges(sid, internal_only, labels, bindings, suffix, direct,cost_filter)
        if sid in self.cache:
            return self.cache[sid]
        context = self.contexts[sid]
        key = (self.state_ids[sid], context.stage, context.reference, context.captures, context.color_history)
        template = self.successor_templates.get(key)
        if template is None:
            result = super().raw_edges(sid)
            template = []
            for edge in result:
                after = self.states[edge.target]
                _, _, event = self.metadata(edge.action, self.states[sid], after)
                packet = self.packet_identity(after) if event['packet'] and event['attacker'] else None
                template.append((edge, packet))
            self.successor_templates[key] = tuple(template)
            self.stats['shared_successor_templates'] = len(self.successor_templates)
            return result
        self.stats['successor_template_hits'] = self.stats.get('successor_template_hits', 0) + 1
        result = []
        for edge, packet in template:
            target, cost, components = edge.target, edge.cost, edge.components
            if packet is not None:
                w = int(context.w_memory != 0 and context.w_memory == packet)
                if w != components[2]:
                    cost += self.weights['W'] * (w - components[2])
                    components = components[:2] + (w, components[3])
            else:
                reached = self.contexts[target]
                memory = 0 if self.terminal_history_dead and reached.stage == len(self.sequence) else context.w_memory
                if reached.w_memory != memory:
                    reached = HistoryContext(reached.stage, reached.reference, memory, reached.captures,
                        reached.totals, reached.extra_cost, reached.occurrences, reached.tracks, reached.origin_cost, color_history=reached.color_history)
                    target = self.intern_context(self.states[target], reached)
            result.append(edge if target == edge.target and components is edge.components else
                HistoryEdge(target, edge.action, cost, edge.label, components, edge.ordinary, edge.decision, edge.new_decision))
        self.cache[sid] = tuple(result)
        return self.cache[sid]

    def packet_bucket_edges(self,sid,cost_filter,labels=None):
        """Reuse exact colored firings across different last-packet memories.

        Build each base-cost bucket with W memory zero once. An attacker send
        overwrites that memory, so its contracted targets are identical for
        every source memory. Other events preserve the source memory. Only
        equality with the sent packet can add W; no binding is approximated.
        """
        context=self.contexts[sid];before=self.states[sid]
        result=[]
        for base in sorted({cost_filter,cost_filter-self.weights['W']}):
            if base<=0:continue
            key=('bucket',self.state_ids[sid],context.stage,context.reference,context.captures,context.color_history,base)
            template=self.successor_templates.get(key)
            if template is None and labels is not None:
                key=key+(tuple(sorted(labels)),)
                template=self.successor_templates.get(key)
            if template is None:
                zero=HistoryContext(context.stage,context.reference,0,context.captures,context.totals,
                    context.extra_cost,context.occurrences,context.tracks,context.origin_cost, color_history=context.color_history)
                template=[]
                for edge in super().raw_edges(None,labels=labels,direct=(before,zero),cost_filter=base):
                    after,reached=edge.target
                    _,_,event=self.metadata(edge.action,before,after)
                    packet=self.packet_identity(after) if event['packet'] and event['attacker'] else None
                    targets=(self.zero_frontiers(after,reached) if self.contract_ranking_zeros and is_visible(edge)
                             else ((after,reached),))
                    for state,ctx in targets:
                        target=self.intern_context(state,ctx)
                        template.append((HistoryEdge(target,edge.action,edge.cost,edge.label,edge.components,
                            edge.ordinary,edge.decision,edge.new_decision),packet))
                template=tuple(template);self.successor_templates[key]=template
                self.stats['shared_successor_templates']=self.stats.get('shared_successor_templates',0)+1
            else:self.stats['successor_template_hits']=self.stats.get('successor_template_hits',0)+1
            for edge,packet in template:
                if labels is not None and edge.label not in labels:continue
                target,cost,components=edge.target,edge.cost,edge.components
                if packet is not None:
                    w=int(context.w_memory!=0 and context.w_memory==packet)
                    cost+=self.weights['W']*w
                    if cost!=cost_filter:continue
                    components=components[:2]+(w,components[3])
                else:
                    if cost!=cost_filter:continue
                    reached=self.contexts[target]
                    memory=0 if self.terminal_history_dead and reached.stage==len(self.sequence) else context.w_memory
                    if reached.w_memory!=memory:
                        reached=HistoryContext(reached.stage,reached.reference,memory,reached.captures,reached.totals,
                            reached.extra_cost,reached.occurrences,reached.tracks,reached.origin_cost, color_history=reached.color_history)
                        target=self.intern_context(self.states[target],reached)
                result.append(HistoryEdge(target,edge.action,cost,edge.label,components,
                    edge.ordinary,edge.decision,edge.new_decision))
        return tuple(result)

    def total_cost(self, sid):
        raise RuntimeError('Compact ranking stores accumulated cost in the queue; use full replay for trace costs.')

    full_cost = total_cost


def dijkstra_ordered_eager(graph, k, initial=None):
    """Generic Dijkstra for K distinct visible words through ordered goals.

    A queue entry is (g, word); pending[(g,word)] holds its colored graph nodes.
    Every visible edge has positive configured cost; epsilon/internal edges
    have cost zero. Queue priorities use g only, with no heuristic or layer.

    A cheaper coloring can dominate a dearer coloring ONLY for the SAME
    visible prefix AND identical future-cost state. All colored alternatives,
    including dearer ones, are reconstructed in the independent full replay.
    Different words that reconverge at a node are never discarded.
    """
    found = expanded = 0
    accepted, frontier = set(), SearchFrontier(graph,k if SAFE_K_DOMINANCE else 0)
    if hasattr(graph,'reset_dominance'):graph.reset_dominance()
    graph.stats.update(algorithm='Generic ordered-goal Dijkstra', queue_priority='accumulated_cost_only',
                       per_goal_quota=None, colors_capped=False, search_restarts=0)

    def enqueue(cost, word, seeds):
        if graph.bounds['cost'] and cost > graph.bounds['cost']:
            graph.stats['bound_rejections'] += len(seeds)
            return
        frontier.push(cost, word, seeds)
        graph.stats['peak_queue'] = max(graph.stats['peak_queue'],len(frontier))

    try:
        if initial is None:
            enqueue(0,(),graph.seeds())
        else:
            for cost, word, seeds in initial:
                enqueue(cost, tuple(word), seeds)
        while frontier and found < k:
            graph.check()
            cost,word,seeds = frontier.pop()
            if not seeds:
                continue
            closed = graph.closure(seeds)
            graph.closures.pop(seeds,None)
            subset = frontier.settle(cost,word,closed)
            if not subset:
                continue
            if word not in accepted and any(graph.is_goal(s) for s in subset):
                accepted.add(word)
                found += 1
                yield {'rank':found,'cost':cost,'sequence':list(word),'variant_costs_complete':False,
                       'cost_scope':'minimum complete word cost; all colored executions restored at export'}
                if found == k:
                    break
            if all(graph.is_goal(s) for s in subset):
                continue
            if graph.max_prefixes and expanded >= graph.max_prefixes:
                raise BudgetReached('prefix_limit')
            targets = defaultdict(set)
            for sid in sorted(subset):
                for edge in graph.edges(sid):
                    if not is_visible(edge):
                        continue
                    if edge.cost <= 0:
                        raise ValueError('A visible action needs positive cost.')
                    targets[edge.label,edge.cost].add(edge.target)
                if perf_counter()-graph.last_progress >= 10:
                    print(f'  {getattr(graph, "progress_label", "")}Generating successors: cost={cost}; contexts={len(graph.states):,}; queued={len(frontier):,}; {frontier_progress(frontier)}',flush=True)
                    graph.last_progress=perf_counter()
            for (label,added),reached in sorted(targets.items()):
                enqueue(cost+added,word+(label,),reached)
            expanded += 1
            if perf_counter()-graph.last_progress >= 10:
                print(f'  {getattr(graph, "progress_label", "")}Expanded={expanded:,}; queued={len(frontier):,}; cost={cost}; contexts={len(graph.states):,}; {frontier_progress(frontier)}',flush=True)
                graph.last_progress=perf_counter()
        graph.stats['status'] = 'found_k' if found==k else 'exhausted'
    except BudgetReached as exc:
        graph.stats['status'] = str(exc)
    except KeyboardInterrupt:
        graph.stats['status'] = 'interrupted'
    except sqlite3.Error as exc:
        graph.stats.update(status='storage_error',storage_error=str(exc))
        print(f'Frontier storage error: {exc}',flush=True)
    finally:
        graph.stats.update(found=found,expanded_prefixes=expanded,dominated_same_word_contexts=frontier.impl.dominated,
                           peak_contexts=len(graph.states),peak_physical_markings=len(graph.physical_states),
                           elapsed_seconds=perf_counter()-graph.started,**frontier.details())
        frontier.close()


def configured_edge_costs(graph):
    """All possible positive configured event costs, without firing bindings."""
    costs=set()
    for rule in graph.model.rules:
        if not graph.history_enabled:
            if rule.cost:costs.add(rule.cost)
            continue
        default={'packet':any(rule.name.startswith(p) for p in graph.history.get('packet_prefixes',['PACKET_SEND_'])),
                 'attacker':bool(graph.history.get('attacker_suffix')) and rule.name.endswith(graph.history['attacker_suffix']), 'wait':0}
        for event in [default]+[{**default,**r} for r in graph.event_candidates[rule.name]]:
            n=int(bool(event['packet']));t=event['wait']
            for a in ((0,1) if event['attacker'] and (n or t) else (0,)):
                possible_w=event['attacker'] and (bool(n) if graph.w_mode=='previous_attacker_packet' else bool(a))
                for w in ((0,1) if possible_w else (0,)):
                    cost=graph.weighted((n,a,w,t))
                    if cost:costs.add(cost)
        if rule.cost:costs.add(rule.cost)
    return tuple(sorted(costs))


def frontier_first_cost(frontier):
    impl=frontier.impl if isinstance(frontier,SearchFrontier) else frontier
    if not len(impl):return math.inf
    if isinstance(impl,MemoryFrontier):return impl.heap[0][0]
    return impl.db.execute('SELECT cost FROM queue ORDER BY cost,sort_key LIMIT 1').fetchone()[0]


def dijkstra_ordered_k_paths(graph, k, initial=None):
    """Dijkstra with lazy generation of arcs, ordered by their ACTUAL cost.

    A task at g+c generates only edges costing c from a settled g prefix.
    Thus no ungenerated successor can cost less than its queued task. Goals
    may be accepted before more expensive packet bindings are materialized.
    All bindings are still available for subsequent buckets or full replay.
    """
    if (not LAZY_COST_EXPANSION or getattr(getattr(graph,'extension_cost',None),'__func__',None) is not QueryGraph.extension_cost):
        yield from dijkstra_ordered_eager(graph,k,initial);return
    frontier=SearchFrontier(graph,k if SAFE_K_DOMINANCE else 0)
    work=getattr(graph,'work_directory',Path(RESULTS)/'_search_work')
    tasks=SearchFrontier(graph,0)
    if hasattr(graph,'reset_dominance'):graph.reset_dominance()
    costs=configured_edge_costs(graph);accepted=set();found=expanded=batches=0
    graph.stats.update(algorithm='Dijkstra with lazy actual-cost arc generation',queue_priority='accumulated_cost_only',
        lazy_cost_expansion=True,per_goal_quota=None,colors_capped=False,search_restarts=0)
    def enqueue(cost,word,seeds):
        if graph.bounds['cost'] and cost>graph.bounds['cost']:return
        frontier.push(cost,word,seeds)
        graph.stats['peak_queue']=max(graph.stats['peak_queue'],len(frontier)+len(tasks))
    try:
        if initial is None:enqueue(0,(),graph.seeds())
        else:
            for cost,word,seeds in initial:enqueue(cost,tuple(word),seeds)
        while (frontier or tasks) and found<k:
            graph.check()
            if frontier_first_cost(frontier)<=frontier_first_cost(tasks):
                cost,word,seeds=frontier.pop()
                if not seeds:continue
                closed=graph.closure(seeds);graph.closures.pop(seeds,None)
                subset=frontier.settle(cost,word,closed)
                if not subset:continue
                if word not in accepted and any(graph.is_goal(s) for s in subset):
                    accepted.add(word);found+=1
                    yield {'rank':found,'cost':cost,'sequence':list(word),'variant_costs_complete':False,
                        'cost_scope':'minimum complete word cost; all colored executions restored at export'}
                    if found==k:break
                sources={s for s in subset if not graph.is_goal(s)}
                if not sources:continue
                if graph.max_prefixes and expanded>=graph.max_prefixes:raise BudgetReached('prefix_limit')
                for added in costs:
                    if not graph.bounds['cost'] or cost+added<=graph.bounds['cost']:
                        tasks.push(cost+added,word+(str(added),),sources)
                expanded+=1
            else:
                priority,key,sources=tasks.pop()
                if not sources:continue
                added=int(key[-1]);word=key[:-1];cost=priority-added;targets=defaultdict(set)
                for sid in sorted(sources):
                    for edge in graph.raw_edges(sid,cost_filter=added):
                        if is_visible(edge):targets[edge.label].add(edge.target)
                    if perf_counter()-graph.last_progress>=10:
                        print(f'  {getattr(graph,"progress_label","")}Generating successors: prefix_cost={cost}; added_cost={added}; '
                              f'contexts={len(graph.states):,}; queued={len(frontier)+len(tasks):,}; {frontier_progress(frontier)}',flush=True)
                        graph.last_progress=perf_counter()
                for label,seeds in sorted(targets.items()):enqueue(priority,word+(label,),seeds)
                batches+=1
            if perf_counter()-graph.last_progress>=10:
                print(f'  {getattr(graph,"progress_label","")}Expanded={expanded:,}; queued={len(frontier)+len(tasks):,}; '
                      f'contexts={len(graph.states):,}; {frontier_progress(frontier)}',flush=True)
                graph.last_progress=perf_counter()
        graph.stats['status']='found_k' if found==k else 'exhausted'
    except BudgetReached as exc:graph.stats['status']=str(exc)
    except KeyboardInterrupt:graph.stats['status']='interrupted'
    except sqlite3.Error as exc:graph.stats.update(status='storage_error',storage_error=str(exc))
    finally:
        graph.stats.update(found=found,expanded_prefixes=expanded,successor_cost_batches=batches,
            dominated_same_word_contexts=frontier.impl.dominated,peak_contexts=len(graph.states),
            peak_physical_markings=len(graph.physical_states),elapsed_seconds=perf_counter()-graph.started,**frontier.details())
        frontier.close();tasks.close()


class DijkstraSession:
    """One interruptible Dijkstra queue, with dynamic sources from an earlier goal.

    Every step is selected by actual g (or g+c for a lazy arc batch). A stage
    accepts at most K distinct words. After its quota is full it still follows
    all colors of those retained words, so later colored sources are not lost.
    """
    def __init__(self,graph,k):
        self.graph,self.k=graph,k
        self.lazy=(LAZY_COST_EXPANSION and
            getattr(getattr(graph,'extension_cost',None),'__func__',None) is QueryGraph.extension_cost)
        self.frontier=SearchFrontier(graph,k if SAFE_K_DOMINANCE else 0)
        self.tasks=SearchFrontier(graph,0)
        self.costs=configured_edge_costs(graph) if self.lazy else ()
        self.accepted=set();self.prefixes=None
        self.expanded=self.batches=0;self.closed=False;self.active_seconds=0.0
        self.expansion_check=lambda:None
        graph.reset_dominance()

    @property
    def priority(self):
        return min(frontier_first_cost(self.frontier),frontier_first_cost(self.tasks))

    def eligible_word(self,word):
        return self.prefixes is None or word in self.prefixes

    def push(self,cost,word,seeds):
        if not self.eligible_word(word):return
        if self.graph.bounds['cost'] and cost>self.graph.bounds['cost']:return
        self.frontier.push(cost,tuple(word),seeds)
        self.graph.stats['peak_queue']=max(self.graph.stats['peak_queue'],len(self.frontier)+len(self.tasks))

    def step(self):
        graph=self.graph;graph.check();started=perf_counter();answer=None
        try:
            if frontier_first_cost(self.frontier)<=frontier_first_cost(self.tasks):
                cost,word,seeds=self.frontier.pop()
                if not seeds or not self.eligible_word(word):return None
                closed=graph.closure(seeds);graph.closures.pop(frozenset(seeds),None)
                subset=self.frontier.settle(cost,word,closed)
                if not subset:return None
                goals={s for s in subset if graph.is_goal(s)}
                row=None
                if goals and word not in self.accepted:
                    if len(self.accepted)<self.k:
                        self.accepted.add(word)
                        row={'rank':len(self.accepted),'cost':cost,'sequence':list(word),
                             'variant_costs_complete':False,'cost_scope':'minimum retained-stage complete word cost'}
                        if len(self.accepted)==self.k:
                            self.prefixes={w[:i] for w in self.accepted for i in range(len(w)+1)}
                    else:goals=set()
                if goals:answer=row,cost,word,goals
                sources={s for s in subset if not graph.is_goal(s)}
                can_extend=self.prefixes is None or any(len(w)>len(word) and w[:len(word)]==word for w in self.accepted)
                if sources and can_extend:
                    self.expansion_check()
                    if graph.max_prefixes and self.expanded>=graph.max_prefixes:raise BudgetReached('prefix_limit')
                    if self.lazy:
                        for added in self.costs:
                            if not graph.bounds['cost'] or cost+added<=graph.bounds['cost']:
                                self.tasks.push(cost+added,word+(str(added),),sources)
                    else:
                        targets=defaultdict(set)
                        for sid in sorted(sources):
                            for edge in graph.edges(sid):
                                if is_visible(edge):
                                    if edge.cost<=0:raise ValueError('A visible action needs positive cost.')
                                    targets[edge.label,edge.cost].add(edge.target)
                        for (label,added),reached in sorted(targets.items()):
                            self.push(cost+added,word+(label,),reached)
                    self.expanded+=1
            else:
                priority,key,sources=self.tasks.pop();added=int(key[-1]);word=key[:-1];cost=priority-added
                if not sources or not self.eligible_word(word):return None
                allowed=(None if self.prefixes is None else
                    {w[len(word)] for w in self.accepted if len(w)>len(word) and w[:len(word)]==word})
                if allowed==set():return None
                targets=defaultdict(set)
                for sid in sources:
                    for edge in graph.raw_edges(sid,labels=allowed,cost_filter=added):
                        if is_visible(edge):targets[edge.label].add(edge.target)
                    if perf_counter()-graph.last_progress>=10:
                        self.progress(f'Generating successors: prefix_cost={cost}; added_cost={added}')
                for label,seeds in sorted(targets.items()):self.push(priority,word+(label,),seeds)
                self.batches+=1
            if perf_counter()-graph.last_progress>=10:self.progress(f'Expanded={self.expanded:,}')
            return answer
        finally:self.active_seconds+=perf_counter()-started

    def progress(self,activity):
        graph=self.graph
        print(f'  {getattr(graph,"progress_label","")}{activity}; queued={len(self.frontier)+len(self.tasks):,}; '
              f'contexts={len(graph.states):,}; {frontier_progress(self.frontier)}',flush=True)
        graph.last_progress=perf_counter()

    def close(self,status):
        if self.closed:return
        graph=self.graph
        graph.stats.update(status=status,found=len(self.accepted),expanded_prefixes=self.expanded,
            successor_cost_batches=self.batches,active_seconds=self.active_seconds,
            peak_contexts=len(graph.states),peak_physical_markings=len(graph.physical_states),
            elapsed_seconds=perf_counter()-graph.started,**self.frontier.details())
        self.frontier.close();self.tasks.close();self.closed=True
        self.expansion_check=lambda:None


class CheckpointQueryGraph(CompactQueryGraph):
    """Stop at one checkpoint while retaining the full ordered-goal monitor."""
    def __init__(self, *args, checkpoint, **kwargs):
        self.checkpoint = checkpoint
        super().__init__(*args, **kwargs)

    def is_goal(self, sid):
        return self.contexts[sid].stage >= self.checkpoint


def checkpoint_endpoints(graph, word, incoming):
    """All eligible colored endpoints of one retained word, with minimum g.

    Fixed-word replay restores expensive colors that ranking has not popped.
    Each seed retains its own incoming prefix, complete marking and cost.
    Higher past costs at an identical future-cost state can share its minimum;
    the final unrestricted exporter restores every successful colored trace.
    """
    word = tuple(word)
    heap, best, ends = [], {}, {}

    def push(cost, position, sid):
        if graph.bounds['cost'] and cost > graph.bounds['cost']:
            return
        key = position, sid
        if cost < best.get(key, math.inf):
            best[key] = cost
            heappush(heap, (cost, position, sid))

    for position in range(len(word) + 1):
        for cost, seeds in incoming.get(word[:position], ()):
            for sid in seeds:
                push(cost, position, sid)
    while heap:
        graph.check()
        cost, position, sid = heappop(heap)
        if cost != best[position, sid]:
            continue
        if graph.is_goal(sid):
            if position == len(word):
                ends[sid] = min(cost, ends.get(sid, math.inf))
            continue
        allowed = {word[position]} if position < len(word) else set()
        for edge in graph.raw_edges(sid, labels=allowed):
            visible = is_visible(edge)
            if visible and (position == len(word) or edge.label != word[position]):
                continue
            push(cost + edge.cost, position + int(visible), edge.target)
    return ends


def resolve_stage_quotas(value, count):
    """Expand one shared quota, or validate one positive quota per goal."""
    if type(count) is not int or count < 1:
        raise ValueError('Stage quotas require a nonempty ordered goal sequence.')
    if type(value) is int:
        quotas = (value,) * count
    elif isinstance(value, (list, tuple)) and len(value) == count:
        quotas = tuple(value)
    else:
        raise ValueError('PATHS_PER_STAGE must be a positive integer or a list/tuple with one positive integer per ordered goal.')
    if any(type(quota) is not int or quota < 1 for quota in quotas):
        raise ValueError('Each stage quota must be a positive integer.')
    return quotas


class StagedDijkstra:
    """A shared quota per checkpoint, ranked by cumulative cost from the start.

    A stage uses one multi-source Dijkstra queue for ALL retained prefixes.
    A quota is one shared integer or a list with one entry per goal. Each cap
    counts distinct complete prefixes across all parents. Endpoint colors are
    uncapped. Complete markings, history and costs survive each handoff.
    """
    def __init__(self, model, start, sequence, history, quota, max_markings=0,
                 max_prefixes=0, max_queue=0, seconds=0, bounds=None, output=None,
                 all_endpoints=False):
        if not sequence:
            raise ValueError('Staged Dijkstra needs ordered checkpoints.')
        self.model, self.start, self.sequence, self.history = model, start, sequence, history
        self.quota = quota
        self.quotas = resolve_stage_quotas(quota, len(sequence))
        self.max_markings, self.max_prefixes, self.max_queue, self.seconds = max_markings, max_prefixes, max_queue, seconds
        self.bounds = {'cost': 0, 'packets': 0, 'wait': 0, 'occurrences': {}, **(bounds or {})}
        self.output = output
        self.all_endpoints = all_endpoints
        self.state_count = self.physical_count = 0
        self.stats = {'status': 'running', 'algorithm': 'Stage-capped multi-source Dijkstra',
                      'queue_priority': 'accumulated_cost_from_initial_marking',
                      'per_goal_quota': quota, 'stage_quotas': list(self.quotas),
                      'colors_capped': False, 'processes': 1,
                      'peak_contexts': 0, 'peak_physical_markings': 0,
                      'expanded_prefixes': 0, 'stages': [], 'global_shortest_guarantee': False,
                      'w_mode': (history or {}).get('w_mode', 'decision_history')}

    def stage_limit(self, checkpoint, k):
        quota = self.quotas[checkpoint - 1]
        return min(quota, k) if checkpoint == len(self.sequence) else quota

    def paths(self, k):
        self.stats['effective_stage_quotas'] = ([k] * len(self.sequence) if self.all_endpoints else
            [self.stage_limit(i, k) for i in range(1, len(self.sequence) + 1)])
        if self.all_endpoints:
            # One actual-cost scheduler across checkpoints is needed to rank
            # their endpoints together. It is single-process, not parallel.
            yield from self.pipelined_paths(k)
            return
        if (PIPELINE_STAGES and LAZY_COST_EXPANSION and COMPACT_RESULTS and
                CheckpointQueryGraph.extension_cost is QueryGraph.extension_cost):
            yield from self.pipelined_paths(k)
            return
        if GRAPH_STORAGE in {'auto','sqlite'}:
            yield from self.disk_paths(k)
            return
        started = perf_counter()
        incoming_snapshots = None
        complete = 0
        try:
            for checkpoint in range(1, len(self.sequence) + 1):
                remaining = self.seconds - (perf_counter() - started) if self.seconds else 0
                if self.seconds and remaining <= 0:
                    raise BudgetReached('time_limit')
                left = self.max_prefixes - self.stats['expanded_prefixes'] if self.max_prefixes else 0
                if self.max_prefixes and left <= 0:
                    raise BudgetReached('prefix_limit')
                graph = CheckpointQueryGraph(self.model, self.start, self.sequence, self.history,
                    self.max_markings, left, self.max_queue, remaining, self.bounds, checkpoint=checkpoint)
                graph.progress_label = f'Stage {checkpoint}/{len(self.sequence)}: '
                if self.output is not None:
                    graph.work_directory = Path(self.output)/'_search_work'
                limit = self.stage_limit(checkpoint, k)
                if incoming_snapshots is None:
                    initial = [(0, (), graph.seeds())]
                else:
                    flat, source = [], []
                    for word, entries in incoming_snapshots:
                        for cost, snapshot in entries:
                            flat.append(snapshot)
                            source.append((word, cost))
                    mapped = graph.load_seeds(flat)
                    grouped = defaultdict(set)
                    for (word, cost), sid in zip(source, mapped):
                        grouped[cost, word].add(sid)
                    initial = [(cost, word, seeds) for (cost, word), seeds in sorted(grouped.items())]
                    del flat, source, mapped, grouped
                incoming = defaultdict(list)
                for cost, word, seeds in initial:
                    incoming[tuple(word)].append((cost, seeds))
                print(f"Stage {checkpoint}/{len(self.sequence)}: {self.sequence[checkpoint-1].get('label', 'checkpoint')}; "
                      f"cap={limit:,} TOTAL; incoming prefixes={len(incoming):,}", flush=True)
                retained, found = [], 0
                stage_file = None
                if self.output is not None and not COMPACT_RESULTS:
                    directory = Path(self.output) / 'stages'
                    directory.mkdir(parents=True, exist_ok=True)
                    stage_file = (directory / f'stage_{checkpoint:02d}_paths.jsonl').open('w', encoding='utf-8')
                search = dijkstra_ordered_k_paths(graph, limit, initial)
                try:
                    for row in search:
                        found += 1
                        row.update(search_mode='staged', selection_cost=row['cost'], checkpoint=checkpoint)
                        print(f"Stage {checkpoint}/{len(self.sequence)} found {found}/{limit}: "
                              f"total cost={row['cost']}; visible firings={len(row['sequence'])}", flush=True)
                        if stage_file is not None:
                            stage_file.write(json.dumps(row) + '\n'); stage_file.flush()
                        callback=getattr(self,'on_stage_found',None)
                        if callback is not None and checkpoint<len(self.sequence):callback(checkpoint,row)
                        if checkpoint == len(self.sequence):
                            complete += 1
                            row['rank'] = complete
                            yield row
                        else:
                            ends = checkpoint_endpoints(graph, row['sequence'], incoming)
                            if not ends or min(ends.values()) != row['cost']:
                                raise RuntimeError('Stage replay disagrees with the selected prefix cost.')
                            snapshots = graph.snapshots(ends)
                            retained.append((tuple(row['sequence']),
                                [(ends[sid], snapshot) for sid, snapshot in zip(sorted(ends), snapshots)]))
                finally:
                    search.close()
                    if stage_file is not None:
                        stage_file.close()
                    stage_stats = {**graph.stats, 'checkpoint': checkpoint, 'quota': limit, 'per_goal_quota': limit,
                                   'retained_words': found, 'incoming_words': len(incoming)}
                    self.stats['stages'].append(stage_stats)
                    self.stats['expanded_prefixes'] += graph.stats.get('expanded_prefixes', 0)
                    self.state_count, self.physical_count = len(graph.states), len(graph.physical_states)
                    self.stats['peak_contexts'] = max(self.stats['peak_contexts'], self.state_count)
                    self.stats['peak_physical_markings'] = max(self.stats['peak_physical_markings'], self.physical_count)
                status = graph.stats['status']
                del search, graph, incoming, initial, incoming_snapshots
                incoming_snapshots = retained
                gc.collect()
                if status not in {'found_k', 'exhausted'}:
                    self.stats['status'] = status
                    break
                if found == 0:
                    self.stats['status'] = 'staged_no_continuation'
                    break
            else:
                self.stats['status'] = 'staged_complete'
        except BudgetReached as exc:
            self.stats['status'] = str(exc)
        except KeyboardInterrupt:
            self.stats['status'] = 'interrupted'
        finally:
            self.stats.update(found=complete, elapsed_seconds=perf_counter()-started)

    def pipelined_paths(self,k):
        """Interleave exact goal-to-goal Dijkstra by the least pending actual g.

        Early stages need not fill their quotas before a later stage runs.
        Every accepted stage word precedes any still-unseen cheaper stage word:
        all its predecessors have g <= its cost, including earlier-stage work.
        New colors of an accepted prefix continue crossing the checkpoint at
        their actual costs. Full colored replay is needed only for final HTML.
        """
        started=perf_counter();sessions={};complete=0
        status='exhausted' if self.all_endpoints else 'staged_no_continuation'
        work=Path(self.output or RESULTS)/'_search_work'
        self.stats.update(stage_scheduling='pipelined_actual_cost',stage_endpoint_replays=0)
        if self.all_endpoints:
            self.stats.update(algorithm='Dijkstra across ordered checkpoint endpoints',
                per_goal_quota=None,global_shortest_guarantee=True,
                result_endpoints='all_goals',endpoint_identity='(checkpoint, visible word)')
        def session(checkpoint):
            if checkpoint not in sessions:
                remaining=max(.000001,self.seconds-(perf_counter()-started)) if self.seconds else 0
                graph=CheckpointQueryGraph(self.model,self.start,self.sequence,self.history,
                    self.max_markings,self.max_prefixes,self.max_queue,remaining,self.bounds,checkpoint=checkpoint)
                graph.progress_label=f'Stage {checkpoint}/{len(self.sequence)}: '
                graph.work_directory=work
                # With a TOTAL K budget, no checkpoint can contribute more
                # than K outputs. This limit cannot prune before we stop.
                limit=k if self.all_endpoints else self.stage_limit(checkpoint,k)
                sessions[checkpoint]=DijkstraSession(graph,limit)
                sessions[checkpoint].expansion_check=check_expansions
                print(f'Stage {checkpoint}/{len(self.sequence)}: {self.sequence[checkpoint-1].get("label","checkpoint")}; '
                      f'cap={limit:,} TOTAL; pipelined Dijkstra',flush=True)
            return sessions[checkpoint]
        def check_expansions():
            if self.max_prefixes and sum(s.expanded for s in sessions.values())>=self.max_prefixes:
                raise BudgetReached('prefix_limit')
        try:
            first=session(1);first.push(0,(),first.graph.seeds())
            while sessions:
                priority,_,checkpoint=min((s.priority,-number,number) for number,s in sessions.items())
                if math.isinf(priority):break
                if self.seconds and perf_counter()-started>=self.seconds:raise BudgetReached('time_limit')
                current=sessions[checkpoint];event=current.step()
                if event is None:continue
                row,cost,word,goals=event
                if row is not None:
                    row.update(search_mode='all_goals' if self.all_endpoints else 'staged',
                        selection_cost=cost,checkpoint=checkpoint,stage_rank=row['rank'])
                    if self.all_endpoints:row['cost_scope']='minimum cost from initial marking through this ordered checkpoint'
                    print(f'Stage {checkpoint}/{len(self.sequence)} found {row["rank"]}/{current.k}: '
                          f'total cost={cost}; visible firings={len(word)}',flush=True)
                    callback=getattr(self,'on_stage_found',None)
                    if callback is not None and not self.all_endpoints and checkpoint<len(self.sequence):callback(checkpoint,row)
                if checkpoint<len(self.sequence):
                    following=session(checkpoint+1)
                    seeds=set()
                    for sid in goals:
                        seeds.add(following.graph.import_snapshot(current.graph.snapshot_one(sid)))
                        if len(seeds)>=512:following.push(cost,word,seeds);seeds=set()
                    if seeds:following.push(cost,word,seeds)
                if row is not None and (self.all_endpoints or checkpoint==len(self.sequence)):
                    complete+=1;row['rank']=complete;yield row
                    limit=k if self.all_endpoints else self.stage_limit(len(self.sequence),k)
                    if complete>=limit:
                        status='found_k' if self.all_endpoints else 'staged_complete'
                        break
            if not self.all_endpoints and complete and status=='staged_no_continuation':status='staged_complete'
        except BudgetReached as exc:status=str(exc)
        except KeyboardInterrupt:status='interrupted'
        except sqlite3.Error as exc:
            status='storage_error';self.stats['storage_error']=str(exc)
        finally:
            for checkpoint,current in sorted(sessions.items()):
                graph=current.graph
                current.close('found_k' if len(current.accepted)>=current.k else
                              'exhausted' if math.isinf(current.priority) else 'stopped_after_total_results' if self.all_endpoints else 'stopped_after_final_results')
                self.stats['stages'].append({**graph.stats,'checkpoint':checkpoint,'quota':current.k,
                    'retained_words':len(current.accepted),'quota_filled':len(current.accepted)>=current.k,
                    'quota_scope':'shared total K; no independent stage pruning' if self.all_endpoints else 'per stage'})
                self.stats['expanded_prefixes']+=current.expanded
                self.stats['peak_contexts']=max(self.stats['peak_contexts'],len(graph.states))
                self.stats['peak_physical_markings']=max(self.stats['peak_physical_markings'],len(graph.physical_states))
                graph.close()
            self.state_count=sum(len(s.graph.states) for s in sessions.values())
            self.physical_count=sum(len(s.graph.physical_states) for s in sessions.values())
            self.stats.update(status=status,found=complete,elapsed_seconds=perf_counter()-started)

    def disk_paths(self, k):
        """Same stage selection, with streamed colored handoffs instead of lists."""
        started=perf_counter();complete=0;handoff=None
        work=Path(self.output or RESULTS)/'_search_work'
        try:
            for checkpoint in range(1,len(self.sequence)+1):
                remaining=self.seconds-(perf_counter()-started) if self.seconds else 0
                if self.seconds and remaining<=0:raise BudgetReached('time_limit')
                left=self.max_prefixes-self.stats['expanded_prefixes'] if self.max_prefixes else 0
                if self.max_prefixes and left<=0:raise BudgetReached('prefix_limit')
                graph=CheckpointQueryGraph(self.model,self.start,self.sequence,self.history,
                    self.max_markings,left,self.max_queue,remaining,self.bounds,checkpoint=checkpoint)
                graph.progress_label=f'Stage {checkpoint}/{len(self.sequence)}: '
                graph.work_directory=work
                seeds=StageLedger(work);outgoing=StageLedger(work);stage_file=None;search=None;found=0
                limit=self.stage_limit(checkpoint,k)
                try:
                    if handoff is None:
                        seeds.add_seed((),0,graph.initial)
                    else:
                        graph.reset_registry()
                        for word,cost,record in handoff.snapshot_rows():
                            graph.check();seeds.add_seed(word,cost,graph.import_snapshot(record))
                        handoff.close();handoff=None
                    print(f'Stage {checkpoint}/{len(self.sequence)}: {self.sequence[checkpoint-1].get("label","checkpoint")}; '
                          f'cap={limit:,} TOTAL; incoming prefixes={len(seeds):,}; graph={"sqlite" if graph.registry is not None else "memory"}',flush=True)
                    if self.output is not None and not COMPACT_RESULTS:
                        directory=Path(self.output)/'stages';directory.mkdir(parents=True,exist_ok=True)
                        stage_file=(directory/f'stage_{checkpoint:02d}_paths.jsonl').open('w',encoding='utf-8')
                    search=dijkstra_ordered_k_paths(graph,limit,seeds.groups())
                    for row in search:
                        found+=1;row.update(search_mode='staged',selection_cost=row['cost'],checkpoint=checkpoint)
                        print(f'Stage {checkpoint}/{len(self.sequence)} found {found}/{limit}: '
                              f'total cost={row["cost"]}; visible firings={len(row["sequence"])}',flush=True)
                        if stage_file is not None:stage_file.write(json.dumps(row)+'\n');stage_file.flush()
                        callback=getattr(self,'on_stage_found',None)
                        if callback is not None and checkpoint<len(self.sequence):callback(checkpoint,row)
                        if checkpoint==len(self.sequence):
                            complete+=1;row['rank']=complete;yield row
                        else:
                            minimum=None
                            for sid,cost in checkpoint_endpoint_rows(graph,row['sequence'],seeds):
                                minimum=cost if minimum is None else min(cost,minimum)
                                outgoing.add_snapshot(row['sequence'],cost,graph.snapshot_one(sid))
                            if minimum!=row['selection_cost']:
                                raise RuntimeError('Stage endpoint replay disagrees with its selection cost.')
                finally:
                    if search is not None:search.close()
                    if stage_file is not None:stage_file.close()
                    self.state_count,self.physical_count=len(graph.states),len(graph.physical_states)
                    self.stats['stages'].append({**graph.stats,'checkpoint':checkpoint,'quota':limit,
                        'per_goal_quota':limit,'retained_words':found,'incoming_words':len(seeds)})
                    self.stats['expanded_prefixes']+=graph.stats.get('expanded_prefixes',0)
                    self.stats['peak_contexts']=max(self.stats['peak_contexts'],self.state_count)
                    self.stats['peak_physical_markings']=max(self.stats['peak_physical_markings'],self.physical_count)
                    status=graph.stats['status'];graph.close();seeds.close()
                del search,graph,seeds
                if status not in {'found_k','exhausted'}:
                    outgoing.close();self.stats['status']=status;break
                if not found:
                    outgoing.close();self.stats['status']='staged_no_continuation';break
                if checkpoint<len(self.sequence):handoff=outgoing
                else:outgoing.close()
                del outgoing
                gc.collect()
            else:self.stats['status']='staged_complete'
        except BudgetReached as exc:self.stats['status']=str(exc)
        except KeyboardInterrupt:self.stats['status']='interrupted'
        finally:
            if handoff is not None:handoff.close()
            if 'outgoing' in locals():outgoing.close()
            self.stats.update(found=complete,elapsed_seconds=perf_counter()-started)


def checkpoint_endpoint_rows(graph, word, incoming):
    """Stream all endpoint colors using a disk-backed fixed-word Dijkstra."""
    word=tuple(word)
    queue=SearchFrontier(graph,0)
    try:
        for position in range(len(word)+1):
            for cost,seeds in incoming.get(word[:position],()):queue.push(cost,(str(position),),seeds)
        while queue:
            graph.check();cost,key,seeds=queue.pop();position=int(key[0])
            for sid in queue.settle(cost,key,seeds):
                if graph.is_goal(sid):
                    if position==len(word):yield sid,cost
                    continue
                allowed={word[position]} if position<len(word) else set()
                for edge in graph.raw_edges(sid,labels=allowed):
                    visible=is_visible(edge)
                    if visible and (position==len(word) or edge.label!=word[position]):continue
                    total=cost+edge.cost
                    if graph.bounds['cost'] and total>graph.bounds['cost']:continue
                    queue.push(total,(str(position+int(visible)),),{edge.target})
    finally:queue.close()


def history_k_paths(graph, k, exclude=()):
    """One uniform-cost queue for COMPLETE ordered-goal visible words.

    A word's correlated subset can contain different accumulated costs. Its
    queue key is the minimum ACCUMULATED cost over all contexts. Remaining-cost
    estimates never enter queue priorities: this is Dijkstra, not A*. A verified
    projection may only prune a proven infeasible/excess-bound prefix. Accepting words are
    queued separately at their actual minimum completion cost, with acceptance
    first on equal-cost ties. This prevents
    a cheaper unfinished colored alternative from misranking an expensive goal.
    """
    found = expanded = 0
    try:
        first = graph.closure(graph.seeds())
        heap = [(min(graph.total_cost(s) for s in first), 0, (), first)]
        while heap and found < k:
            graph.check()
            cost, kind, word, subset = heappop(heap)
            if kind == -1:
                if word in exclude:
                    continue
                found += 1
                finals = [s for s in subset if graph.is_goal(s)]
                final_costs = [graph.total_cost(s) for s in finals]
                winner = min((s for s in finals if graph.total_cost(s)==cost),key=lambda s:(graph.full_cost(s),s))
                yield {"rank": found, "cost": cost, "cost_range": [min(final_costs), max(final_costs)],
                       "sequence": list(word), 'completion_witness':{'full_cost':graph.full_cost(winner)}}
                continue
            # Defer zero-cost closure until this word reaches the queue head.
            # Zero-cost descendants preserve accumulated cost; no heuristic
            # estimate enters the Dijkstra queue key.
            closed = graph.closure(subset)
            bound = min(graph.total_cost(s) for s in closed)
            if bound > cost:
                heappush(heap, (bound, 0, word, closed))
                continue
            subset = closed
            finals = [s for s in subset if graph.is_goal(s)]
            if finals:
                heappush(heap, (min(graph.total_cost(s) for s in finals), -1, word, subset))
            if all(graph.is_goal(s) for s in subset):
                continue
            if graph.max_prefixes and expanded >= graph.max_prefixes:
                raise BudgetReached("prefix_limit")
            for label, target in graph.outgoing(subset):
                if graph.max_queue and len(heap) >= graph.max_queue:
                    raise BudgetReached("queue_limit")
                heappush(heap, (min(graph.total_cost(s) for s in target), 0, word + (label,), target))
            expanded += 1
            graph.stats["peak_queue"] = max(graph.stats["peak_queue"], len(heap))
            if perf_counter() - graph.last_progress >= 10:
                print(f"  Expanded={expanded:,}; queued={len(heap):,}; lower cost={cost}; contexts={len(graph.states):,}", flush=True)
                graph.last_progress = perf_counter()
        graph.stats["status"] = "found_k" if found == k else "exhausted"
    except BudgetReached as exc:
        graph.stats["status"] = str(exc)
    except KeyboardInterrupt:
        graph.stats["status"] = "interrupted"
    finally:
        graph.stats.update(found=found, expanded_prefixes=expanded,
                          elapsed_seconds=perf_counter() - graph.started)


def dijkstra_cost_slices(graph, k, exclude=()):
    """Dijkstra on (visible word, accumulated cost) subsets of exact contexts.

    A cheap colored binding must not force eager expansion of the SAME word's
    expensive bindings. Merge only contexts with equal g in each queue item.
    Visible edges have strictly positive cost, so all predecessors of a queued
    (word,g) item are settled before it is popped; their seeds can be unioned.
    Different costs for the same word remain separate, eligible queue items.
    """
    found = expanded = 0
    graph.stats['queue_priority'] = 'accumulated_cost_only'
    accepted = set(exclude)
    accepted_witnesses = {}
    pending = defaultdict(set)
    for sid in graph.seeds():
        pending[graph.total_cost(sid),()].add(sid)
    heap = []
    for cost,word in pending:
        heappush(heap,(cost,0,word))
    try:
        while heap and found < k:
            graph.check()
            cost, kind, word = heappop(heap)
            if kind == -1:
                if word in accepted:
                    continue
                accepted.add(word)
                found += 1
                yield {'rank':found, 'cost':cost, 'sequence':list(word), 'variant_costs_complete':False,
                       'completion_witness':accepted_witnesses.pop((cost,word))}
                continue
            subset = graph.closure(pending.pop((cost,word)))
            if any(graph.total_cost(s) != cost for s in subset):
                raise RuntimeError('A zero-cost closure changed accumulated cost.')
            if word not in accepted and any(graph.is_goal(s) for s in subset):
                finals = [s for s in subset if graph.is_goal(s)]
                winner = min(finals,key=lambda s:(graph.full_cost(s),s))
                accepted_witnesses[cost,word] = {'full_cost':graph.full_cost(winner),
                    'totals':dict(zip(graph.KEYS,graph.contexts[winner].totals)),
                    'annotations':graph.annotations(winner)}
                heappush(heap,(cost,-1,word))
            if all(graph.is_goal(s) for s in subset):
                continue
            if graph.max_prefixes and expanded >= graph.max_prefixes:
                raise BudgetReached('prefix_limit')
            for label, targets in graph.outgoing(subset):
                by_cost = defaultdict(set)
                for sid in targets:
                    target_cost = graph.total_cost(sid)
                    if target_cost <= cost:
                        raise RuntimeError('A visible event must increase accumulated cost.')
                    by_cost[target_cost].add(sid)
                for target_cost,seeds in by_cost.items():
                    key = target_cost, word+(label,)
                    if key not in pending:
                        if graph.max_queue and len(heap) >= graph.max_queue:
                            raise BudgetReached('queue_limit')
                        pending[key] = set()
                        heappush(heap,(target_cost,0,key[1]))
                    pending[key].update(seeds)
            expanded += 1
            graph.stats['peak_queue'] = max(graph.stats['peak_queue'],len(heap))
            if perf_counter()-graph.last_progress >= 10:
                print(f'  Expanded={expanded:,}; queued={len(heap):,}; lower cost={cost}; contexts={len(graph.states):,}',flush=True)
                graph.last_progress = perf_counter()
        graph.stats['status'] = 'found_k' if found == k else 'exhausted'
    except BudgetReached as exc:
        graph.stats['status'] = str(exc)
    except KeyboardInterrupt:
        graph.stats['status'] = 'interrupted'
    finally:
        graph.stats.update(found=found, expanded_prefixes=expanded,
                           elapsed_seconds=perf_counter()-graph.started)


def resumable_history_k_paths(graph, k):
    """Globally shortest complete words, using persistent Dijkstra cost slices.

    Active entries are ordered by accumulated cost g only. An admissible
    completion estimate can put a context into a deferred bucket until its
    increasing completion-cost layer is eligible. Raising a layer MOVES those
    buckets back to the active queue; it never repeats the initial search.
    No history is forgotten merely because it cannot repeat in this layer.
    Distinct visible words remain distinct, including reconverging prefixes.
    Full colored costs and individual internal firings are restored at export.
    """
    found = expanded = 0
    active, pending, deferred, deferred_heap = [], {}, {}, []
    processed, accepted = {}, set()
    use_layers = bool(AUTOMATIC_COST_LAYERS and graph.projection_bound)
    ceiling = 0 if use_layers else math.inf
    layer_found, layers, expansion_costs = 0, [], []
    graph.completion_ceiling = None  # Never discard work inside raw_edges().
    graph.stats.update(algorithm='Resumable global Dijkstra / cost slices',
                       queue_priority='accumulated_cost_only', search_restarts=0,
                       per_goal_quota=None, colors_capped=False)

    def remaining(sid):
        if not use_layers or graph.is_goal(sid):
            return 0
        key = graph.states[sid], graph.contexts[sid].stage
        if key not in graph.remaining_cache:
            graph.remaining_cache[key] = graph.mandatory_completion_bound(*key)
        return graph.remaining_cache[key]

    def activate(cost, word, seeds):
        key = cost, word
        seeds = set(seeds) - processed.get(key, set())
        if not seeds:
            return
        if key not in pending:
            pending[key] = set()
            heappush(active, (cost, word))
        pending[key].update(seeds)

    def enqueue(cost, word, seeds):
        buckets = defaultdict(set)
        for sid in seeds:
            estimate = cost + remaining(sid)
            if math.isinf(estimate):
                continue  # A proved dead end, never a resource cutoff.
            if graph.bounds['cost'] and estimate > graph.bounds['cost']:
                graph.stats['bound_rejections'] += 1
                continue
            buckets[estimate].add(sid)
        for estimate, reached in buckets.items():
            if estimate <= ceiling:
                activate(cost, word, reached)
            else:
                key = estimate, cost, word
                if key not in deferred:
                    deferred[key] = set()
                    heappush(deferred_heap, key)
                deferred[key].update(reached)
        size = len(active) + len(deferred_heap)
        graph.stats['peak_queue'] = max(graph.stats['peak_queue'], size)
        if graph.max_queue and size > graph.max_queue:
            raise BudgetReached('queue_limit')

    try:
        for sid in graph.seeds():
            enqueue(graph.total_cost(sid), (), {sid})
        while (active or deferred_heap) and found < k:
            graph.check()
            if not active:
                layers.append({'ceiling': ceiling, 'new_results': found-layer_found,
                               'expanded_prefixes_total': expanded})
                layer_found = found
                ceiling = deferred_heap[0][0]
                print(f'Completion layer <= {ceiling}: resuming deferred Dijkstra work (no restart).', flush=True)
                while deferred_heap and deferred_heap[0][0] <= ceiling:
                    key = heappop(deferred_heap)
                    _, cost, word = key
                    activate(cost, word, deferred.pop(key))
                continue
            cost, word = heappop(active)
            key = cost, word
            seeds = pending.pop(key)
            seed_key = frozenset(seeds)
            subset = graph.closure(seed_key) - processed.get(key, set())
            graph.closures.pop(seed_key, None)  # Per-word subset caches need not accumulate.
            if not subset:
                continue
            if any(graph.total_cost(s) != cost for s in subset):
                raise RuntimeError('A zero-cost closure changed accumulated cost.')
            processed.setdefault(key, set()).update(subset)
            if word not in accepted:
                finals = [s for s in subset if graph.is_goal(s)]
                if finals:
                    winner = min(finals, key=lambda s:(graph.full_cost(s), s))
                    accepted.add(word)
                    found += 1
                    yield {'rank': found, 'cost': cost, 'sequence': list(word),
                           'variant_costs_complete': False,
                           'completion_witness': {'full_cost': graph.full_cost(winner)}}
                    if found == k:
                        break
            if all(graph.is_goal(s) for s in subset):
                continue
            if graph.max_prefixes and expanded >= graph.max_prefixes:
                raise BudgetReached('prefix_limit')
            # History-aware CPN successor computations are cached by the graph.
            # Reuse those computations without merging different visible words.
            targets_by_label = defaultdict(set)
            for sid in sorted(subset):
                for edge in graph.edges(sid):
                    if is_visible(edge):
                        targets_by_label[edge.label].add(edge.target)
            for label, targets in sorted(targets_by_label.items()):
                by_cost = defaultdict(set)
                for sid in targets:
                    reached_cost = graph.total_cost(sid)
                    if reached_cost <= cost:
                        raise RuntimeError('A visible event must increase accumulated cost.')
                    by_cost[reached_cost].add(sid)
                for reached_cost, reached in by_cost.items():
                    enqueue(reached_cost, word+(label,), reached)
            expanded += 1
            if len(expansion_costs) < 100:
                expansion_costs.append([ceiling if math.isfinite(ceiling) else None, cost])
            if perf_counter()-graph.last_progress >= 10:
                print(f'  Expanded={expanded:,}; active={len(active):,}; deferred={len(deferred_heap):,}; cost={cost}; contexts={len(graph.states):,}', flush=True)
                graph.last_progress = perf_counter()
        graph.stats['status'] = 'found_k' if found == k else 'exhausted'
    except BudgetReached as exc:
        graph.stats['status'] = str(exc)
    except KeyboardInterrupt:
        graph.stats['status'] = 'interrupted'
    finally:
        layers.append({'ceiling': ceiling if math.isfinite(ceiling) else None,
                       'new_results': found-layer_found, 'expanded_prefixes_total': expanded})
        graph.stats.update(found=found, expanded_prefixes=expanded,
                           completion_layers=layers, expansion_order_sample=expansion_costs,
                           deferred_buckets_remaining=len(deferred),
                           peak_contexts=len(graph.states),
                           peak_physical_markings=len(graph.physical_states),
                           elapsed_seconds=perf_counter()-graph.started)


def layered_history_k_paths(graph, k):
    """Compatibility name: completion layers now resume instead of restarting."""
    yield from resumable_history_k_paths(graph, k)


def stage_endpoints(graph, word):
    """ALL colored endpoints of this segment, at its next-goal checkpoint.

    Prefix histories remain correlated. No color quota or representative is
    used, and no decision memory is reset at a checkpoint.
    """
    todo = deque((0,s) for s in graph.seeds())
    seen, ends = set(todo),set()
    while todo:
        graph.check()
        position,sid = todo.popleft()
        if graph.is_goal(sid):
            if position==len(word):
                ends.add(sid)
            continue
        allowed = {word[position]} if position<len(word) else set()
        for edge in graph.raw_edges(sid,labels=allowed):
            target = position+int(is_visible(edge)),edge.target
            if target not in seen:
                seen.add(target)
                todo.append(target)
    return ends


def dijkstra_k_paths(graph, k):
    """DIJKSTRA / UNIFORM-COST enumeration of distinct visible firing words.

    A queue item = total cost, complete word, its reachable marking set.
    Same-word colored alternatives merge; different words NEVER disappear just
    because they reach the same marking. No look-ahead or path pruning is used.
    Zero-cost firings are explored in closure() and remain in exported traces.
    """
    found = expanded = 0
    try:
        heap = [(0, (), graph.closure({graph.initial}))]
        while heap and found < k:
            graph.check()
            cost, word, subset = heappop(heap)            # 1. Cheapest word first.
            if any(graph.is_goal(s) for s in subset):
                found += 1
                yield {"rank": found, "cost": cost, "sequence": list(word)}
                if found == k:
                    break
            if graph.max_prefixes and expanded >= graph.max_prefixes:
                raise BudgetReached("prefix_limit")
            for label, edge_cost, target in graph.outgoing(subset):
                if graph.max_queue and len(heap) >= graph.max_queue:
                    raise BudgetReached("queue_limit")
                heappush(heap, (cost + edge_cost, word + (label,), target))  # 2. Queue EVERY move.
            expanded += 1
            graph.stats["peak_queue"] = max(graph.stats["peak_queue"], len(heap))
            if perf_counter() - graph.last_progress >= 10:
                print(f"  Expanded={expanded:,}; queued={len(heap):,}; cost={cost}; markings={len(graph.states):,}", flush=True)
                graph.last_progress = perf_counter()
        graph.stats["status"] = "found_k" if found == k else "exhausted"
    except BudgetReached as exc:
        graph.stats["status"] = str(exc)
    except KeyboardInterrupt:
        graph.stats["status"] = "interrupted"
    finally:
        graph.stats.update(found=found, expanded_prefixes=expanded, elapsed_seconds=perf_counter() - graph.started)


def execution_graph(graph, row, compact_history=True):
    """All correlated executions of one selected word; no new word selection."""
    word = row["sequence"]
    root = (0, graph.initial)
    seen, todo, edges, reverse, goals = {root}, deque([root]), [], defaultdict(list), set()
    while todo:
        if perf_counter() - getattr(graph, 'last_export_progress', 0) >= 10:
            print(f"  Replaying candidate {row['rank']}: visited={len(seen):,}; queued={len(todo):,}; contexts={len(graph.states):,}", flush=True)
            graph.last_export_progress = perf_counter()
        position, sid = source = todo.popleft()
        if graph.is_goal(sid):
            if position == len(word):
                goals.add(source)
            continue
        allowed = {word[position]} if position < len(word) else set()
        constraints = row.get("bindings_by_position", {}).get(str(position), {})
        options = graph.raw_edges(sid, labels=allowed, bindings=constraints,
            suffix=tuple(word[position:]) if compact_history else None) if isinstance(graph, QueryGraph) else graph.edges(sid)
        for edge in options:
            if is_visible(edge) and (position >= len(word) or edge.label != word[position]):
                continue
            target = (position + int(is_visible(edge)), edge.target)
            edges.append((source, target, edge))
            reverse[target].append(source)
            if target not in seen:
                seen.add(target)
                todo.append(target)
    if not goals:
        raise RuntimeError("A ranked word has no completed concrete execution.")
    live, todo = set(goals), deque(goals)
    while todo:
        for source in reverse[todo.popleft()]:
            if source not in live:
                live.add(source)
                todo.append(source)
    del reverse, seen  # Release the forward/reverse traversal indexes before formatting.
    nodes = sorted(live)
    ids = {node: i for i, node in enumerate(nodes)}
    kept = ((a, b, edge) for a, b, edge in edges if a in live and b in live)
    output = {**row, "nodes": [{"state": s, "position": p, "goal": (p, s) in goals,
                **({"stage": graph.contexts[s].stage, "reference": graph.contexts[s].reference,
                    "annotations": graph.annotations(s),
                    "tracks": dict(zip(graph.track_names, graph.contexts[s].tracks)),
                    "totals": dict(zip(graph.KEYS, graph.contexts[s].totals)),
                    "total_cost": graph.total_cost(s)} if isinstance(graph, QueryGraph) else {})}
                for p, s in nodes],
              "root": ids[root], "edges": [{"from": ids[a], "to": ids[b], "action": e.action,
                  "cost": e.cost, "label": e.label,
                  **({"components": dict(zip(graph.KEYS, e.components)), "ordinary": e.ordinary,
                      "decision": e.decision, "new_decision": e.new_decision,
                      **({"repeated_attacker_packet": bool(e.components[2])}
                         if graph.w_mode == 'previous_attacker_packet' else {})} if isinstance(e, HistoryEdge) else {})}
                  for a, b, e in kept], "graph_complete": True}
    if isinstance(graph, QueryGraph):
        costs = [graph.total_cost(s) for _, s in goals]
        ranked = row.get('result_role') != 'illustration_not_ranked'
        if ranked and min(costs) != row['cost'] and row.get('search_mode')!='staged':
            raise RuntimeError('Unrestricted replay disagrees with the ranked minimum cost.')
        if ranked and row.get('search_mode')=='staged' and min(costs)>row['cost']:
            raise RuntimeError('Unrestricted replay lost a retained staged witness.')
        output.update(cost=min(costs),cost_range=[min(costs), max(costs)], variant_costs_complete=True,
                      cost_scope='minimum over all compatible colored executions of this complete word')
    return output


def colored_variants(item):
    """Exact finite automaton of ALL bound visible words in one execution graph.

    Zero-cost closures preserve complete correlated nodes. Group only equal
    bound actions, never independently combine per-packet color choices.
    The acyclic automaton can encode millions of words without duplicating
    shared suffixes. Zero-cost cycles stay in the original execution graph.
    """
    adjacency = defaultdict(list)
    for edge in item["edges"]:
        adjacency[edge["from"]].append(edge)

    @lru_cache(None)
    def closure(seeds):
        seen, todo = set(seeds), list(seeds)
        while todo:
            for edge in adjacency[todo.pop()]:
                if edge["label"] is None and edge["to"] not in seen:
                    seen.add(edge["to"])
                    todo.append(edge["to"])
        return frozenset(seen)

    first = closure(frozenset({item["root"]}))
    subsets, ids, states = [first], {first: 0}, []
    for subset in subsets:
        targets = defaultdict(set)
        for node in sorted(subset):
            for edge in adjacency[node]:
                if edge["label"] is not None:
                    targets[edge["action"]].add(edge["to"])
        moves = []
        for action, seeds in sorted(targets.items()):
            reached = closure(frozenset(seeds))
            if reached not in ids:
                ids[reached] = len(subsets)
                subsets.append(reached)
            moves.append([action, ids[reached]])
        states.append({"goal": any(item["nodes"][n]["goal"] for n in subset), "next": moves})
    counts = [0] * len(states)
    for i in reversed(range(len(states))):
        counts[i] = int(states[i]["goal"]) + sum(counts[t] for _, t in states[i]["next"])
        states[i]["count"] = str(counts[i])
    return {"root": 0, "states": states, "count": str(counts[0])}


# Presentation of this TCP model's symbolic domains. This decoder NEVER
# enables/fires transitions, selects search costs, or changes path identity.
SPAN_TEXT = {
    "IRS_MINUS1_EMPTY": ("RCV.NXT-2", "0"),
    "IRS_EMPTY": ("RCV.NXT-1", "0"), "IRS_GET37": ("RCV.NXT-1", "37"),
    "RCV_NXT_EMPTY": ("RCV.NXT", "0"), "RCV_NXT_GET37": ("RCV.NXT", "37"),
    "IN_WND_EMPTY": ("RCV.NXT < SEQ < RCV.NXT+RCV.WND", "0"),
    "IN_WND_GET37": ("RCV.NXT < SEQ < RCV.NXT+RCV.WND", "37"),
    "RIGHT_EDGE_EMPTY": ("RCV.NXT+RCV.WND", "0"),
    "RIGHT_EDGE_GET37": ("RCV.NXT+RCV.WND", "37"),
    "LEFT38_GET37": ("RCV.NXT-39", "37"), "LEFT37_GET37": ("RCV.NXT-38", "37"),
    "LEFT36_GET37": ("RCV.NXT-37", "37"),
    "LEFT_OVERLAP_GET37": ("Old start; 37 bytes overlap RCV.NXT", "37"),
    "OOW_MINUS_ANY": ("Old SEQ/end below RCV.NXT", "0/37 (projected)"),
    "OOW_PLUS_ANY": ("SEQ > RCV.NXT+RCV.WND", "0/37 (projected)"),
}
ACK_TEXT = {"ACK_ZERO": "0", "ACK_2000": "2000", "ACK_ISS": "ISS",
            "ACK_ISS1": "ISS+1", "ACK_ISS2": "ISS+2",
            "ACK_OLD_FAR": "Older than bounded ACK history", "ACK_FUTURE": "Beyond SND.NXT"}


def packet_details(model, before, after, action, style=None):
    """Decode the actual produced tokens, keeping symbolic values explicit."""
    name = action.split(" [", 1)[0]
    actor = 0 if name.endswith(LEFT_ACTOR_SUFFIX) else 1 if name.endswith(RIGHT_ACTOR_SUFFIX) else None
    result = {"actor": actor, "flags": "", "seq": "", "ack": "", "ack_field": None,
              "payload": "", "profiles": "", "checksum": None}
    if (DIAGRAM_STYLE if style is None else style) != "tcp":
        return result

    def tokens(state, place):
        p = model.index.get(place)
        if p is None or not model.domains[p]:
            return []
        return [model.color_names[c] for token, n in model.values[p][state[p]] for c in token for _ in range(n)]

    state = next((n for n, i in model.index.items()
                  if (n == "TCP_ESTABLISHED" or n.startswith("TCP_") and n.endswith("_SERVER")
                      and n not in {"TCP_DEFER_ACCEPT_SERVER"}) and before[i] and not model.domains[i]), "")
    if actor == 0:
        checksum = tokens(after, 'SEG_CHECKSUM_NETWORK')
        result['checksum'] = checksum[0] if len(checksum) == 1 else None
        flags, spans, acks = (tokens(after, n) for n in
                             ("SEG_FLAGS_NETWORK", "SEG_SEQ_LEN_NETWORK", "SEG_ACK_VALUE_NETWORK"))
        if len(flags) != 1 or len(spans) != 1 or len(acks) != 1:
            return result
        control, span, ack = flags[0].removeprefix("TCP_"), spans[0], acks[0]
        result["flags"] = "|".join({"S": "SYN", "A": "ACK", "F": "FIN", "R": "RST"}[c]
                                  for c in control) if control != "NONE" else "NONE"
        result["seq"], result["payload"] = SPAN_TEXT.get(span, (span, "unspecified"))
        if state in {"TCP_LISTEN_SERVER", "TCP_SYN_SENT_SERVER", "TCP_CLOSE_SERVER"} and span in {"IRS_EMPTY", "IRS_GET37"}:
            result["seq"] = "IRS"
        if span in {"OOW_MINUS_ANY", "OOW_PLUS_ANY"} and state not in {"TCP_NEW_SYN_RECV_SERVER", "TCP_SYN_RECV_SERVER"}:
            result["payload"] = "0"
        result["ack_field"] = ACK_TEXT.get(ack, ack)
        result["ack"] = result["ack_field"] if "A" in control else "flag clear"
        result["profiles"] = f"SEQ profile={span}; ACK profile={ack}"
    elif actor == 1:
        checksum = tokens(after, 'SEG_CHECKSUM_RL_NETWORK')
        result['checksum'] = checksum[0] if len(checksum) == 1 else None
        bank = next((n for n in model.names if n.startswith("P_") and n.endswith("_RL_NETWORK") and tokens(after, n)), "")
        values = tokens(after, bank)
        kind = bank.removeprefix("P_").removesuffix("_NETWORK")
        if kind in {"SYN_RL", "SYN_ACK_RL", "ACK_RL", "ACK_FIN_RL", "FIN_ACK_RL"}:
            result["flags"], result["seq"], result["ack"] = {
                "SYN_RL": ("SYN", "ISS", "flag clear"),
                "SYN_ACK_RL": ("SYN|ACK", "ISS", "RCV.NXT"),
                "ACK_RL": ("ACK", "ISS+1", "RCV.NXT"),
                "ACK_FIN_RL": ("ACK", "ISS+2", "RCV.NXT"),
                "FIN_ACK_RL": ("FIN|ACK", "ISS+1", "RCV.NXT"),
            }[kind]
        elif kind in {"RST_BLIND_RL", "RST_KNOWN_RL"}:
            ack = next((v for v in values if v in ACK_TEXT), "?")
            result.update(flags="RST", seq=ACK_TEXT.get(ack, ack), ack="flag clear")
        elif kind.startswith("RST_END"):
            result.update(flags="RST|ACK", seq="0", ack="Offending SEG.SEQ+data+" + kind[7:8])
        result["payload"] = "0"
        result["ack_field"] = result["ack"] if "ACK" in result["flags"].split("|") else None
        result["profiles"] = bank + " <" + ",".join(values) + ">"
    return result


def prepare_diagrams(graph, item):
    """Attach lossless packet alternatives and a compact ALL-variants index."""
    item["variants"] = colored_variants(item)
    item['color_variant_classes'] = list(graph.model.variant_classes)
    item['variant_scalar_domains'] = list(graph.model.variant_domains)
    packets, ids = [], {}
    for edge in item["edges"]:
        if edge["label"] is None:
            continue
        a, b = item["nodes"][edge["from"]]["state"], item["nodes"][edge["to"]]["state"]
        details = packet_details(graph.model, graph.states[a], graph.states[b], edge["action"])
        if isinstance(graph, QueryGraph) and graph.history_enabled:
            before, after = graph.states[a], graph.states[b]
            name, binding = edge["action"].split(" [", 1)[0], graph.binding(edge["action"])
            event = graph.event(name, binding, before, after)
            details.update(delivery=event["delivery"], duration=event["wait"],
                           kind="packet" if event["packet"] else "wait" if event["wait"] else "action")
            details["tuple"] = binding.get("FOUR", "")
            details["ttl"] = binding.get("TTL")
            details["nids_visible"] = bool(event["packet"])
            details["incarnation"] = dict(zip(graph.track_names, graph.contexts[a].tracks)).get(INCARNATION_TRACK, 0)
            if not event["packet"]:
                details.update(actor=None, flags="", seq="", ack="", payload="")
        key = json.dumps(details, sort_keys=True)
        if key not in ids:
            ids[key] = len(packets)
            packets.append(details)
        edge["packet"] = ids[key]
    item["packets"] = packets
    return item


class BoundProbeExecutions:
    """Enumerate exact bound visible words and recover connected full traces."""
    def __init__(self, item):
        self.item = item
        self.adj = defaultdict(list)
        for i, edge in enumerate(item['edges']):
            self.adj[edge['from']].append(i)
        for edges in self.adj.values():
            edges.sort(key=lambda i: (item['edges'][i]['action'], item['edges'][i]['to'], i))

    @staticmethod
    def visible(edge):
        return edge['label'] is not None if 'label' in edge else bool(edge.get('cost', 0))

    def words(self):
        variants = self.item['variants']
        states = variants['states']
        todo, ordinal = [(variants['root'], ())], 0
        while todo:
            node, word = todo.pop()
            if states[node]['goal']:
                ordinal += 1
                yield ordinal, word
            for action, target in reversed(states[node]['next']):
                todo.append((target, word + (action,)))
        if ordinal != int(variants['count']):
            raise RuntimeError('Packet export variant count disagrees with its exact automaton.')

    def trace(self, word):
        item = self.item
        parent, todo = {item['root']: None}, deque([item['root']])
        while todo:
            node = todo.popleft()
            if item['nodes'][node]['goal'] and item['nodes'][node]['position'] == len(word):
                trace = []
                while parent[node] is not None:
                    node, edge_id = parent[node]
                    trace.append(edge_id)
                trace.reverse()
                return trace
            for edge_id in self.adj[node]:
                edge = item['edges'][edge_id]
                position = item['nodes'][node]['position']
                if self.visible(edge) and (position >= len(word) or edge['action'] != word[position]):
                    continue
                if edge['to'] not in parent:
                    parent[edge['to']] = node, edge_id
                    todo.append(edge['to'])
        raise RuntimeError('A bound packet word has no connected successful execution.')


PROBE_TCP_FLAGS = ('SYN', 'ACK', 'PSH', 'FIN', 'RST', 'URG', 'ECE')


def probe_json_bindings(action):
    return dict(re.findall(r'(\w+)=<([^>]+)>', action))


def probe_place_color(graph, item, node, place):
    p = graph.model.index.get(place)
    if p is None or not graph.model.domains[p]:
        return None
    state = graph.states[item['nodes'][node]['state']]
    tokens = graph.model.values[p][state[p]]
    if len(tokens) == 1 and tokens[0][1] == 1 and len(tokens[0][0]) == 1:
        return graph.model.color_names[tokens[0][0][0]]
    return None


def probe_header_number(symbolic, attacker_isn=None):
    """Resolve only explicit literals and IRS offsets; never invent ISS/window."""
    if symbolic is None:
        return None
    text = str(symbolic).strip()
    if re.fullmatch(r'\d+', text):
        return int(text) % (2**32)
    match = re.fullmatch(r'IRS(?:([+-])(\d+))?', text)
    if match and attacker_isn is not None:
        offset = int(match[2] or 0) * (-1 if match[1] == '-' else 1)
        return (attacker_isn + offset) % (2**32)
    return None


def probe_json_details(graph, item, edge):
    details = dict(item['packets'][edge['packet']])
    if details.get('kind') != 'wait' and not details.get('flags'):
        before = graph.states[item['nodes'][edge['from']]['state']]
        after = graph.states[item['nodes'][edge['to']]['state']]
        decoded = packet_details(graph.model, before, after, edge['action'], style='tcp')
        details = {**details, **{k:v for k,v in decoded.items()
                              if v not in ('', None) or k not in details}}
    return details


def tcp_probe_record(graph, item, ordinal, trace):
    """Reference-compatible packet record from one complete CPN execution.

    No independent per-field combinations are made. Waits remain abstract model
    events, not fabricated packets. Optional CPN metadata preserves symbolic
    choices which cannot be encoded in the original numeric header fields.
    """
    packets, wait_events = [], []
    attacker_numbers = dict(globals().get('JSON_ATTACKER_ISNS', {}))
    first_attacker_color = None
    targets, target_ports = set(), set()
    for trace_index, edge_id in enumerate(trace):
        edge = item['edges'][edge_id]
        bindings = probe_json_bindings(edge['action'])
        attacker_color = bindings.get('IRS')
        if attacker_color is None:
            attacker_color = probe_place_color(graph, item, edge['to'], 'A_IRS_ATTACKER')
        if first_attacker_color is None and attacker_color is not None:
            first_attacker_color = attacker_color
            if JSON_ATTACKER_ISN is not None:
                if attacker_color in attacker_numbers and attacker_numbers[attacker_color] != JSON_ATTACKER_ISN:
                    raise ValueError('Configured first attacker ISN conflicts with its per-color mapping.')
                if JSON_ATTACKER_ISN in (number for color,number in attacker_numbers.items() if color != attacker_color):
                    raise ValueError('Different attacker ISN colors must not share a configured numeric ISN.')
                attacker_numbers[attacker_color] = JSON_ATTACKER_ISN
        if not BoundProbeExecutions.visible(edge):
            continue
        details = probe_json_details(graph, item, edge)
        location = {'TraceIndex': trace_index,
                    'VisibleStep': item['nodes'][edge['from']]['position'] + 1,
                    'BeforeMarking': item['nodes'][edge['from']]['state'],
                    'AfterMarking': item['nodes'][edge['to']]['state']}
        kind = details.get('kind')
        if kind == 'wait':
            wait_events.append({'Transition': edge['action'].split(' [', 1)[0],
                                'Units': details.get('duration'),
                                'BeforePacket': len(packets) + 1, **location})
            continue
        is_packet = kind == 'packet' or (kind is None and (details.get('flags') or edge['action'].startswith('PACKET_SEND_')))
        if not is_packet:
            continue
        incoming = details.get('actor') == 1
        if details.get('actor') not in (0, 1) or not details.get('flags'):
            raise ValueError('A modeled TCP transmission lacks decodable actor/flag metadata.')
        active_flags = [] if details['flags'] == 'NONE' else details['flags'].split('|')
        if set(active_flags) - set(PROBE_TCP_FLAGS):
            raise ValueError('Unsupported TCP flag in packet JSON export.')
        tuple_color = (details.get('tuple') or bindings.get('FOUR') or
                       probe_place_color(graph, item, edge['from'], 'CONNECTION_TUPLE_CONTEXT'))
        endpoints = {'source_ip': JSON_SOURCE_IP, 'target_ip': JSON_TARGET_IP,
                     'source_port': JSON_SOURCE_PORT, 'target_port': JSON_TARGET_PORT}
        endpoints.update(JSON_TUPLE_ENDPOINTS.get(tuple_color, {}))
        if endpoints['target_ip'] is not None:targets.add(endpoints['target_ip'])
        if endpoints['target_port'] is not None:target_ports.add(endpoints['target_port'])
        ttl_scope = details.get('ttl') or bindings.get('TTL')
        dpi_only = details.get('delivery') == 'dpi_only' or ttl_scope == 'TTL_NIDS_ONLY'
        attacker_number = attacker_numbers.get(attacker_color)
        seq = probe_header_number(details.get('seq'), attacker_number)
        ack_symbolic = details.get('ack_field')
        ack = probe_header_number(ack_symbolic, attacker_number)
        payload = details.get('payload')
        if payload == '0/37 (projected)':
            length = JSON_PROJECTED_PAYLOAD_LENGTH
        else:
            try:length = int(payload)
            except (TypeError, ValueError) as exc:
                raise ValueError('Unknown payload profile in packet JSON export: ' + str(payload)) from exc
        if incoming:
            if length != 0:raise Unsupported('Server payload bytes are unspecified by this TCP JSON adapter.')
            raw = b''
        elif length == 0:
            raw = b''
        elif length == 37:
            raw = bytes.fromhex(JSON_DATA37_HEX)
            if len(raw) != 37:raise ValueError('JSON_DATA37_HEX must contain exactly 37 bytes.')
        else:
            raise ValueError('Packet JSON supports only the supplied model payload lengths 0 and 37.')
        ip = {'SrcIP': endpoints['target_ip'] if incoming else endpoints['source_ip'],
              'DstIP': endpoints['source_ip'] if incoming else endpoints['target_ip'],
              'ID': None if incoming else JSON_IP_ID,
              'TTL': None if incoming else JSON_NIDS_ONLY_TTL if dpi_only else JSON_SERVER_TTL,
              'Options': None if incoming else []}
        tcp = {'SrcPort': endpoints['target_port'] if incoming else endpoints['source_port'],
               'DstPort': endpoints['source_port'] if incoming else endpoints['target_port'],
               'Window': None if incoming else JSON_CLIENT_WINDOW,
               'Seq': seq, 'Ack': ack,
               'Flags': {flag:flag in active_flags for flag in PROBE_TCP_FLAGS},
               'Options': None if incoming else [],
               'Data': base64.b64encode(raw).decode('ascii')}
        packet = {'SequenceNum': len(packets) + 1, 'Incoming': incoming, 'IP': ip, 'TCP': tcp}
        if JSON_INCLUDE_METADATA:
            packet['CPN'] = {'Transition': edge['action'].split(' [',1)[0],
                'ColorBindings': bindings, 'SymbolicHeaders': {'Seq': details.get('seq'), 'Ack': ack_symbolic,
                'PayloadLength': details.get('payload')}, 'Checksum': details.get('checksum'),
                'TTLScope': ttl_scope, 'Delivery': details.get('delivery'), 'FourTuple': tuple_color,
                'Incarnation': details.get('incarnation'), **location}
        packets.append(packet)
    if getattr(graph,'history_enabled',False):
        expected=sum(item['edges'][i].get('components',{}).get('N',0) for i in trace)
        if len(packets)!=expected:
            raise ValueError('TCP JSON packet count disagrees with the model transmission count.')
    record = {'Probe': f"CPN[path:{item['rank']:06d};variant:{ordinal:06d}]",
              'Domain': JSON_DOMAIN, 'Control': JSON_CONTROL,
              'TargetIP': next(iter(targets)) if len(targets) == 1 else None if targets else JSON_TARGET_IP,
              'TargetPort': next(iter(target_ports)) if len(target_ports) == 1 else None if target_ports else JSON_TARGET_PORT,
              'Packets': packets, 'Label': JSON_LABEL}
    if JSON_INCLUDE_METADATA:
        record['CPN'] = {'PathRank': item['rank'], 'ColorVariant': ordinal,
                        'ColorVariantsInPath': int(item['variants']['count']),
                        'PathMinimumCost': item['cost'],
                        'TraceCost': sum(item['edges'][i]['cost'] for i in trace),
                        'Waits': wait_events}
    return record


def selected_json_style(model):
    if JSON_STYLE not in {'auto','tcp','generic'}:
        raise ValueError('JSON_STYLE must be auto, tcp or generic.')
    required={'SEG_FLAGS_NETWORK','SEG_SEQ_LEN_NETWORK','SEG_ACK_VALUE_NETWORK',
              'A_IRS_ATTACKER','R_ISS_SERVER','TCP_ESTABLISHED'}
    recognized=(required <= set(model.names) and
                {'SEQ_LEN','ACK_VALUE','TCP_FLAGS'} <= model.classes.keys())
    if JSON_STYLE=='tcp' and not recognized:
        raise Unsupported('TCP packet JSON needs the supplied TCP domains; use JSON_STYLE="generic" for another net.')
    return 'tcp' if JSON_STYLE=='tcp' or JSON_STYLE=='auto' and recognized else 'generic'


def validate_json_settings(mode):
    if type(JSON_INCLUDE_METADATA) is not bool:
        raise ValueError('JSON_INCLUDE_METADATA must be Boolean.')
    if mode!='tcp':return
    for name,value in [('JSON_SOURCE_PORT',JSON_SOURCE_PORT),('JSON_TARGET_PORT',JSON_TARGET_PORT)]:
        if value is not None and (type(value) is not int or not 1<=value<=65535):
            raise ValueError(name+' must be a port number or None.')
    for name,value,maximum in [('JSON_CLIENT_WINDOW',JSON_CLIENT_WINDOW,65535),('JSON_IP_ID',JSON_IP_ID,65535)]:
        if type(value) is not int or not 0<=value<=maximum:raise ValueError(name+' is out of range.')
    for name,value in [('JSON_SERVER_TTL',JSON_SERVER_TTL),('JSON_NIDS_ONLY_TTL',JSON_NIDS_ONLY_TTL)]:
        if value is not None and (type(value) is not int or not 1<=value<=255):raise ValueError(name+' must be 1..255 or None.')
    if not isinstance(JSON_ATTACKER_ISNS,dict):raise ValueError('JSON_ATTACKER_ISNS must map colors to uint32 values.')
    values=list(JSON_ATTACKER_ISNS.values())
    for value in values+([JSON_ATTACKER_ISN] if JSON_ATTACKER_ISN is not None else []):
        if type(value) is not int or not 0<=value<2**32:raise ValueError('Configured attacker ISNs must be uint32.')
    if len(set(values))!=len(values):raise ValueError('Different attacker ISN colors need distinct configured numbers.')
    if not isinstance(JSON_TUPLE_ENDPOINTS,dict):raise ValueError('JSON_TUPLE_ENDPOINTS must be a mapping.')
    for endpoints in JSON_TUPLE_ENDPOINTS.values():
        if not isinstance(endpoints,dict) or set(endpoints)-{'source_ip','target_ip','source_port','target_port'}:
            raise ValueError('Each tuple mapping accepts source_ip/target_ip/source_port/target_port.')
        for key in ('source_port','target_port'):
            value=endpoints.get(key)
            if value is not None and (type(value) is not int or not 1<=value<=65535):
                raise ValueError('Tuple endpoint ports must be port numbers or None.')
    if len(bytes.fromhex(JSON_DATA37_HEX))!=37 or JSON_PROJECTED_PAYLOAD_LENGTH not in {0,37}:
        raise ValueError('JSON_DATA37_HEX needs 37 bytes; JSON_PROJECTED_PAYLOAD_LENGTH must be 0 or 37.')


def enumerate_probe_records(graph,item,mode):
    """ALL complete bound words; each record follows one connected execution."""
    executions=BoundProbeExecutions(item)
    for ordinal,word in executions.words():
        trace=executions.trace(word)
        if mode=='tcp':
            yield tcp_probe_record(graph,item,ordinal,trace)
        else:
            yield {'Schema':'pnpro-colored-execution/v1',
                   'Probe':f"CPN[path:{item['rank']:06d};variant:{ordinal:06d}]",
                   'PathRank':item['rank'],'ColorVariant':ordinal,
                   'ColorVariantsInPath':int(item['variants']['count']),
                   'Cost':sum(item['edges'][i]['cost'] for i in trace),
                   'VisibleSequence':list(word),
                   'Firings':[{'Transition':item['edges'][i]['action'].split(' [',1)[0],
                               'ColorBindings':dict(re.findall(r'(\w+)=<([^>]+)>',item['edges'][i]['action'])),
                               'Cost':item['edges'][i]['cost'],
                               'Visible':item['edges'][i]['label'] is not None,
                               'BeforeMarking':{k:v for k,v in graph.model.pretty(graph.states[item['nodes'][item['edges'][i]['from']]['state']]).items() if v!='0'},
                               'AfterMarking':{k:v for k,v in graph.model.pretty(graph.states[item['nodes'][item['edges'][i]['to']]['state']]).items() if v!='0'}}
                              for i in trace]}


class JsonProbeWriter:
    """Commit both JSONL exports one whole path at a time; replay never appends duplicates."""
    def __init__(self,directory,specification):
        self.directory=Path(directory);self.directory.mkdir(parents=True,exist_ok=True)
        s=specification
        model=Model(s['model_file'],s['page'],s['default_cost'],s['cost_overrides'],
                    s['prefix_costs'],s['path_identity'],s.get('color_variant_classes',()))
        self.mode=selected_json_style(model);validate_json_settings(self.mode)
        stem='tcp_probes' if self.mode=='tcp' else 'cpn_paths'
        self.main_name=stem+'.jsonl';self.colors_name=stem+'_color_variants.jsonl'
        self.main=(self.directory/self.main_name).open('w+b')
        self.colors=(self.directory/self.colors_name).open('w+b')
        self.main_hash=hashlib.sha256();self.colors_hash=hashlib.sha256()
        self.rows={};self.color_count=0;self.finished=False
        self.offsets=(0,0)

    def write_item(self,graph,item):
        rank=item['rank']
        if rank in self.rows:return self.rows[rank]
        before_main,before_colors=self.main.tell(),self.colors.tell()
        main_hash,colors_hash=self.main_hash.copy(),self.colors_hash.copy()
        count=0
        try:
            for count,record in enumerate(enumerate_probe_records(graph,item,self.mode),1):
                line=(json.dumps(record,separators=(',',':'),ensure_ascii=True)+'\n').encode()
                self.colors.write(line);colors_hash.update(line)
                if count==1:self.main.write(line);main_hash.update(line)
            if count!=int(item['variants']['count']) or not count:
                raise RuntimeError('JSON output must contain every complete colored word and one representative.')
            for stream in (self.main,self.colors):stream.flush();os.fsync(stream.fileno())
        except BaseException:
            for stream,offset in ((self.main,before_main),(self.colors,before_colors)):
                stream.seek(offset);stream.truncate();stream.flush()
            raise
        self.main_hash,self.colors_hash=main_hash,colors_hash
        self.color_count+=count;self.offsets=(self.main.tell(),self.colors.tell())
        stats={'json_export_state':'complete','json_variants':count}
        self.rows[rank]=stats
        return stats

    def note(self,report):
        report.update(json_requested=True,json_style=self.mode,json_complete=self.finished,
                      json_file=self.main_name,json_records=len(self.rows),
                      json_color_variants_file=self.colors_name,json_color_variants_records=self.color_count,
                      json_committed_bytes={'representatives':self.offsets[0],'color_variants':self.offsets[1]},
                      json_sha256=self.main_hash.hexdigest(),json_color_variants_sha256=self.colors_hash.hexdigest())

    def finish(self,report):
        self.finished=True;self.note(report)
        print(f'JSON: {self.directory/self.main_name} ({len(self.rows)} paths)',flush=True)
        print(f'JSON variants: {self.directory/self.colors_name} ({self.color_count} variants)',flush=True)

    def close(self):
        self.main.close();self.colors.close()


def export_json_results(out,rows,report,specification):
    """JSON-only counterpart of noncompact HTML export; never reruns search."""
    writer=JsonProbeWriter(out,specification)
    try:
        for row in rows:
            graph=replay_graph(specification)
            try:
                item=prepare_diagrams(graph,execution_graph(graph,row))
                row.update(writer.write_item(graph,item))
                row.update(cost=item['cost'],cost_range=item.get('cost_range',[item['cost'],item['cost']]),
                           colored_variants=item['variants']['count'])
                writer.note(report);stream_json(Path(out)/'search_summary.json',report)
            finally:
                if hasattr(graph,'close'):graph.close()
        writer.finish(report)
    finally:
        writer.note(report);writer.close()


def save_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=True, indent=2) + "\n", encoding="utf-8")


def json_chunks(value):
    """Stream containers; encode individual graph records with Python's C encoder.

    This avoids both a whole-page JSON string and Python-level iteration over
    every scalar inside every node/edge. No record or color is truncated.
    """
    if isinstance(value, dict):
        record = ('action' in value and 'from' in value or 'position' in value and 'state' in value
                  or 'goal' in value and 'next' in value)
        flat = len(value) <= 128 and all(not isinstance(v,(dict,list,tuple)) for v in value.values())
        if record or flat:
            yield json.dumps(value,ensure_ascii=True,separators=(',',':'))
            return
        yield '{'
        for i,(key,item) in enumerate(value.items()):
            if i:yield ','
            if not isinstance(key,str):raise TypeError('Export object keys must be strings.')
            yield json.dumps(key,ensure_ascii=True)+':'
            yield from json_chunks(item)
        yield '}'
    elif isinstance(value,(list,tuple)):
        yield '['
        for i,item in enumerate(value):
            if i:yield ','
            yield from json_chunks(item)
        yield ']'
    else:
        yield json.dumps(value,ensure_ascii=True,separators=(',',':'))


def stream_json(path, value):
    """Atomic JSON write without creating a second whole-document string."""
    temporary = path.with_name(path.name + '.tmp')
    with temporary.open('w', encoding='utf-8') as stream:
        stream.writelines(json_chunks(value))
        stream.write('\n')
    temporary.replace(path)


def write_browser(path, data):
    """One complete path per HTML page; stream the embedded JSON payload."""
    before, after = BROWSER.split('__DATA__')
    before = before.replace('href="paths.csv"', 'href="../../paths.csv"').replace(
        'href="paths.jsonl"', 'href="../../paths.jsonl"').replace(
        'href="execution_graphs.jsonl"', 'href="execution_graph.json"')
    temporary = path.with_name(path.name+'.tmp')
    with temporary.open('w', encoding='utf-8') as stream:
        stream.write(before)
        for chunk in json_chunks(data):
            stream.write(chunk.replace('<', '\\u003c'))
        stream.write(after)
    temporary.replace(path)


def replay_graph(specification):
    """Fresh model AND history pools: no previous word's contexts are retained."""
    s = specification
    model = Model(s['model_file'], s['page'], s['default_cost'], s['cost_overrides'],
                  s['prefix_costs'], s['path_identity'], s.get('color_variant_classes', ()))
    start = model.initial if s['initial_marking'] is None else model.read_marking(s['initial_marking'])
    if s['goal_sequence']:
        graph=QueryGraph(model, start, s['goal_sequence'], s['history_costs'], 0, 0, 0, 0, s['bounds'])
        graph.word_cache=RecomputableCache(EXPORT_CACHE_ENTRIES,EXPORT_CACHE_ROWS)
        return graph
    return Reachability(model, start, s['goals'], s['goal_match'], s['goal_empty_places'],
                        s['goal_no_zero_cost_enabled'], 0, 0, 0, 0)


def compact_markings(graph, item):
    """Losslessly deduplicate physical markings shared by history contexts."""
    physical_ids, markings, references = {}, {}, {}
    for sid in sorted({node['state'] for node in item['nodes']}):
        state = graph.states[sid]
        mid = physical_ids.get(state)
        if mid is None:
            mid = str(len(physical_ids))
            physical_ids[state] = mid
            markings[mid] = {name: value for name, value in graph.model.pretty(state).items() if value != '0'}
        references[str(sid)] = mid
    return {'format': 'physical_markings_v2', 'places': graph.model.names,
            'state_to_marking': references, 'markings': markings}


def export_results(out, rows, report, specification):
    """Stream independent complete path bundles. No color limit or sampling.

    Live replay memory is one word's model/contexts/graph plus the small path
    summaries, rather than every word's graph. A single word may still be large.
    Full individual firings, costs, correlations and markings remain available.
    """
    exported, total_variants, peak_contexts = [], 0, 0
    json_writer=JsonProbeWriter(out,specification) if EXPORT_JSON else None
    if json_writer is not None:json_writer.note(report)
    report.update(html_complete=False, export_status='running', exported_paths=0,
                  export_format='per_path_pages_v2', state_id_scope='per_path',
                  execution_graphs_format='per_path_file_references', color_variant_limit=None)
    stream_json(out/'search_summary.json', report)
    index_rows=[]
    index_section={'report':report,'specification':specification,'rows':index_rows}
    write_results_index(out,index_section,report_url='search_summary.json')
    with (out/'execution_graphs.jsonl').open('w', encoding='utf-8') as graphs:
        try:
            for row in rows:
                started = perf_counter()
                print(f"Exporting {row['rank']}/{len(rows)}: replaying ALL colored variants", flush=True)
                replay = replay_graph(specification)
                item = execution_graph(replay, row)
                print(f"  Indexing all colors: {len(item['nodes']):,} nodes; {len(item['edges']):,} edges",flush=True)
                item = prepare_diagrams(replay, item)
                if json_writer is not None:
                    row.update(json_writer.write_item(replay,item));json_writer.note(report)
                peak_contexts = max(peak_contexts, len(replay.states))
                marking_data = compact_markings(replay, item)
                item['state_id_scope'] = 'per_path'
                directory = out/'paths'/f"path_{row['rank']:06d}"
                directory.mkdir(parents=True, exist_ok=True)
                stream_json(directory/'execution_graph.json', item)
                stream_json(directory/'markings.json', marking_data)
                print(f"  Writing page: {len(item['nodes']):,} nodes; {len(item['edges']):,} edges; {len(marking_data['markings']):,} unique physical markings", flush=True)
                page_report = {**report, 'requested':1, 'requested_k_reached':True,
                               'html_complete':True, 'export_status':'complete',
                               'parent_search_status':report['status'], 'parent_found':len(rows),
                               'parent_requested':report['requested']}
                data = {'report':page_report, 'paths':[item], 'markings':marking_data['markings'],
                        'state_markings':marking_data['state_to_marking'],
                        'display':{'lanes':LANE_NAMES, 'style':DIAGRAM_STYLE, 'batch':VARIANTS_PER_BATCH,
                                   'middlebox':MIDDLEBOX_NAME, 'variant_menu_size':VARIANT_MENU_SIZE,
                                   'default_rank':row['rank'], 'back_url':'../../index.html',
                                   'place_names':marking_data['places']}}
                write_browser(directory/'index.html', data)
                row.update(cost=item['cost'], cost_range=item.get('cost_range',[item['cost'],item['cost']]),
                           variant_costs_complete=True, cost_scope=item.get('cost_scope',report['cost_scope']))
                count = item['variants']['count']
                relative = directory.relative_to(out).as_posix()
                summary = {'rank':row['rank'], 'cost':row['cost'], 'colored_variants':count,
                           'graph_file':relative+'/execution_graph.json',
                           'markings_file':relative+'/markings.json', 'page':relative+'/index.html'}
                graphs.write(json.dumps(summary,separators=(',',':'))+'\n'); graphs.flush()
                index_rows.append({**row,'page':relative+'/index.html',
                                   'colored_variants':count,'export_state':'complete'})
                exported.append(summary)
                total_variants += int(count)
                report.update(exported_paths=len(exported), colored_packet_variants=str(total_variants),
                              export_peak_contexts=peak_contexts)
                stream_json(out/'search_summary.json',report)
                write_results_index(out,index_section,report_url='search_summary.json')
                print(f"  Exported {row['rank']}/{len(rows)}: {count} colored variants; {perf_counter()-started:.1f}s", flush=True)
                # Release the full model too: its color multisets and caches
                # otherwise outlive the query graph and accumulate across words.
                del data, marking_data, item, replay, page_report
                gc.collect()
            report.update(html_complete=True,export_status='complete')
        except KeyboardInterrupt:
            report.update(html_complete=False,export_status='interrupted')
            print('Export interrupted; completed path pages and saved search words are retained.',flush=True)
        except Exception as exc:
            report.update(html_complete=False,export_status='error',export_error=str(exc))
            raise
        finally:
            if json_writer is not None:
                if report['export_status']=='complete':json_writer.finish(report)
                else:json_writer.note(report)
                json_writer.close()
            stream_json(out/'markings.json',{'format':'per_path_marking_files_v2','paths':exported})
            stream_json(out/'search_summary.json',report)
            write_results_index(out,index_section,report_url='search_summary.json')
    return exported


def write_compact_browser(path, data):
    path.parent.mkdir(parents=True,exist_ok=True)
    before,after=BROWSER.split('__DATA__')
    for old,kind in [('paths.csv','csv'),('paths.jsonl','paths'),('execution_graphs.jsonl','graph'),('markings.json','markings')]:
        before=before.replace(f'href="{old}"',f'href="#" onclick="downloadEmbedded(\'{kind}\');return false"')
    temporary=path.with_name(path.name+'.tmp')
    with temporary.open('w',encoding='utf-8') as stream:
        stream.write(before)
        for chunk in json_chunks(data):stream.write(chunk.replace('<','\\u003c'))
        stream.write(after)
    temporary.replace(path)


def write_results_index(directory, section, stages=(), back_url=None, json_files=None, report_url='run_manifest.json'):
    """Lightweight two-pane index; load only the selected saved report."""
    directory=Path(directory);directory.mkdir(parents=True,exist_ok=True)
    report=section['report'];goals=section.get('specification',{}).get('goal_sequence',[])
    rows=[]
    for row in section['rows']:
        rank=int(row['rank'])
        page=str(row.get('page',f'paths/path_{rank:06d}.html'))
        if Path(page).is_absolute() or '..' in Path(page).parts or ':' in page or not page.endswith('.html'):
            raise ValueError('A result index needs local relative HTML report paths.')
        checkpoint=row.get('checkpoint');endpoint=''
        if type(checkpoint) is int and 1<=checkpoint<=len(goals):
            endpoint=f'Goal {checkpoint}: '+goals[checkpoint-1].get('label',f'Goal {checkpoint}')
        rows.append({'rank':rank,'cost':row['cost'],'variants':row.get('colored_variants'),
                     'state':row.get('export_state','complete'),'page':page,'endpoint':endpoint,
                     'actions':len(row.get('sequence',[])),
                     'search':' '.join(map(str,row.get('sequence',[])))})
    if json_files is None:
        json_files=[(report.get('json_file'),'Packet sequences: one variant per path'),
                    (report.get('json_color_variants_file'),'Packet sequences: all color variants')]
    data={'title':report.get('result_scope','Complete lifecycle paths'),
          'status':str(report.get('status','running')),'requested':report.get('requested',len(rows)),
          'stage_prefix':report.get('result_role')=='stage_prefix',
          'capped':report.get('global_shortest_guarantee') is False,
          'rows':rows,'stages':list(stages),'back_url':back_url,'report_url':report_url,
          'downloads':[{'href':name,'label':label} for name,label in json_files if name]}
    before,after=RESULTS_INDEX.split('__INDEX_DATA__')
    # Render the split view immediately; links also target the right pane
    # without depending on the index's enhancement script.
    cards=[]
    for i,row in enumerate(rows):
        detail=(f'{int(row["variants"]):,} colored variants' if row['variants'] is not None else 'Color export pending')
        cards.append(f'<a href="{html.escape(row["page"],quote=True)}?embed=1#r={row["rank"]}" '
                     f'data-rank="{row["rank"]}" target="probe-report"'+(' class="active" aria-current="page"' if i==0 else '')+
                     f'><b>Path {row["rank"]} · cost {html.escape(str(row["cost"]))}</b>'
                     f'<small>{detail} · {row["actions"]} visible actions</small>'+
                     (f'<small>{html.escape(row["endpoint"])}</small>' if row['endpoint'] else '')+
                     f'<small>{html.escape(str(row["state"]))}</small></a>')
    frame=(f'src="{html.escape(rows[0]["page"],quote=True)}?embed=1#r={rows[0]["rank"]}"' if rows else 'hidden')
    selected=(f'Path {rows[0]["rank"]} · cost {html.escape(str(rows[0]["cost"]))}' if rows else 'Choose a path')
    before=before.replace('__INDEX_LIST__',''.join(cards) or '<p>No path reports are available yet.</p>')
    before=before.replace('__INDEX_FRAME__',frame).replace('__INDEX_EMPTY__','hidden' if rows else '')
    before=before.replace('__INDEX_SELECTED__',selected).replace('__INDEX_COUNT__',f'{len(rows)} paths shown')
    temporary=directory/'index.html.tmp'
    with temporary.open('w',encoding='utf-8') as stream:
        stream.write(before)
        for chunk in json_chunks(data):stream.write(chunk.replace('<','\\u003c'))
        stream.write(after)
    temporary.replace(directory/'index.html')


def refresh_index_page(directory=None):
    """Rebuild only results/index.html; never simulate or modify probe pages."""
    root=Path(RESULTS if directory is None else directory).expanduser().resolve()
    if not root.is_dir():raise FileNotFoundError('Results directory does not exist: '+str(root))
    if root==HERE or HERE.is_relative_to(root):
        raise ValueError('Choose a results directory separately from the source folder.')
    manifest=root/'run_manifest.json';stages=[];report_url='run_manifest.json'
    if manifest.is_file():
        section=json.loads(manifest.read_text(encoding='utf-8'))
        if not isinstance(section,dict) or not {'report','rows'}<=section.keys():
            raise ValueError('The saved run manifest has no result list.')
        stages=[{'href':f'stages/stage_{int(key):02d}/index.html',
                 'label':f'Checkpoint {int(key)} · {len(stage["rows"])} prefix results'}
                for key,stage in section.get('stages',{}).items()]
    else:
        report_file=root/'search_summary.json';report_url='search_summary.json' if report_file.is_file() else None
        report=json.loads(report_file.read_text(encoding='utf-8')) if report_file.is_file() else {}
        saved={}
        for name in ('paths.jsonl','execution_graphs.jsonl'):
            path=root/name
            if not path.is_file():continue
            with path.open(encoding='utf-8') as stream:
                for line in stream:
                    if not line.strip():continue
                    row=json.loads(line)
                    if 'rank' in row:saved[row['rank']]={**saved.get(row['rank'],{}),**row}
        rows=[]
        for rank,row in sorted(saved.items()):
            candidates=[row.get('page'),f'paths/path_{int(rank):06d}.html',f'paths/path_{int(rank):06d}/index.html']
            page=next((name for name in candidates if name and (root/name).is_file()),None)
            if page:rows.append({**row,'page':page,'export_state':row.get('export_state','complete')})
        if not rows:
            for path in sorted([*root.glob('paths/path_*.html'),*root.glob('paths/path_*/index.html')]):
                match=re.search(r'<script type="application/json" id="data">([\s\S]*?)</script>',path.read_text(encoding='utf-8'))
                if not match:continue
                payload=json.loads(match.group(1))
                if len(payload.get('paths',[]))!=1:continue
                row=payload['paths'][0]
                rows.append({**row,'page':path.relative_to(root).as_posix(),
                             'colored_variants':row.get('variants',{}).get('count'),'export_state':'complete'})
        if not rows:
            raise FileNotFoundError('No saved probe reports found in '+str(root)+'. Set RESULTS to the folder containing the generated reports.')
        section={'report':{**report,'requested':report.get('requested',len(rows))},'rows':rows}
    write_results_index(root,section,stages=stages,report_url=report_url)
    print(f'Updated index only: {root/"index.html"} ({len(section["rows"])} probes).',flush=True)
    return root/'index.html'


def refresh_diagram_pages(directory=None):
    """Refresh completed HTML from its saved payload without running a search."""
    root=Path(RESULTS if directory is None else directory).expanduser().resolve()
    if not root.is_dir():raise FileNotFoundError('Results directory does not exist: '+str(root))
    if root==HERE or HERE.is_relative_to(root):
        raise ValueError('Choose a results directory separately from the source folder.')
    count=0
    for path in sorted(root.rglob('*.html')):
        content=path.read_text(encoding='utf-8')
        match=re.search(r'<script type="application/json" id="data">([\s\S]*?)</script>',content)
        if match is None:continue       # Landing pages and unfinished previews.
        data=json.loads(match.group(1))
        if not isinstance(data,dict) or not {'report','paths','markings','display'}<=data.keys():continue
        write_compact_browser(path,data)
        count+=1
        if count==1 or count%25==0:print(f'Refreshed {count} diagram pages...',flush=True)
    manifest=root/'run_manifest.json'
    if manifest.is_file():
        saved=json.loads(manifest.read_text(encoding='utf-8'))
        if isinstance(saved,dict) and {'report','rows'}<=saved.keys():
            stages=[{'href':f'stages/stage_{int(key):02d}/index.html',
                     'label':f'Checkpoint {int(key)} · {len(section["rows"])} prefix results'}
                    for key,section in saved.get('stages',{}).items()]
            write_results_index(root,saved,stages=stages)
            for key,section in saved.get('stages',{}).items():
                write_results_index(root/'stages'/f'stage_{int(key):02d}',section,
                    back_url='../../index.html',json_files=[],report_url='../../run_manifest.json')
    elif (root/'search_summary.json').is_file() and (root/'execution_graphs.jsonl').is_file():
        report=json.loads((root/'search_summary.json').read_text(encoding='utf-8'))
        rows={}
        if (root/'paths.jsonl').is_file():
            for line in (root/'paths.jsonl').read_text(encoding='utf-8').splitlines():
                if line.strip():
                    row=json.loads(line);rows[row['rank']]=row
        pages=[]
        for line in (root/'execution_graphs.jsonl').read_text(encoding='utf-8').splitlines():
            if line.strip():
                item=json.loads(line)
                if 'page' in item:
                    pages.append({**rows.get(item['rank'],{}),**item,'export_state':'complete'})
        if pages:
            write_results_index(root,{'report':report,'rows':pages},report_url='search_summary.json')
    print(f'Refreshed {count} diagram pages and available result indexes in {root}; saved paths and packet JSON are unchanged.',flush=True)
    return count


def export_compact_page(path, row, report, specification, shared_graph=None, json_writer=None):
    """One complete all-color page; no duplicate graph/marking sidecar files."""
    graph=shared_graph if shared_graph is not None else replay_graph(specification)
    try:
        item=prepare_diagrams(graph,execution_graph(graph,row))
        if json_writer is not None:row.update(json_writer.write_item(graph,item))
        if EXPORT_HTML:
            marking_data=compact_markings(graph,item)
            page_report={**report,'requested':1,'requested_k_reached':True,'html_complete':True,'export_status':'complete'}
            data={'report':page_report,'paths':[item],'markings':marking_data['markings'],
                'state_markings':marking_data['state_to_marking'],
                'display':{'lanes':LANE_NAMES,'style':DIAGRAM_STYLE,'batch':VARIANTS_PER_BATCH,
                    'middlebox':MIDDLEBOX_NAME,'variant_menu_size':VARIANT_MENU_SIZE,'default_rank':row['rank'],
                    'back_url':report.get('back_url','../index.html'),'place_names':marking_data['places'],'compact':True}}
            write_compact_browser(path,data)
        row.update(cost=item['cost'],cost_range=item['cost_range'],variant_costs_complete=True,
                   colored_variants=item['variants']['count'],export_state='complete')
    finally:
        if shared_graph is None:
            if hasattr(graph,'close'):graph.close()
            del graph
            gc.collect()


class LivePublisher:
    """Atomically publish previews, full variants and one recoverable manifest."""
    def __init__(self, out, report, specification, saved=None):
        self.out=Path(out);self.out.mkdir(parents=True,exist_ok=True)
        self.data=saved or {'report':report,'specification':specification,'rows':[],'stages':{}}
        self.replay_graphs={}
        self.json_writer=JsonProbeWriter(self.out,specification) if EXPORT_JSON else None
        if not EXPORT_JSON:self.data['report'].update(json_requested=False,json_complete=False)
        self.save()

    def close(self):
        for graph in self.replay_graphs.values():
            if hasattr(graph,'close'):graph.close()
        self.replay_graphs.clear()
        if self.json_writer is not None:self.json_writer.close()

    def __del__(self):
        try:self.close()
        except Exception:pass

    def section(self, checkpoint=None):
        if checkpoint is None:return self.data,self.out
        key=str(checkpoint)
        if key not in self.data['stages']:
            spec=dict(self.data['specification']);spec['goal_sequence']=spec['goal_sequence'][:checkpoint]
            report={**self.data['report'],'goal_sequence':spec['goal_sequence'],'result_role':'stage_prefix',
                'result_scope':f'Partial lifecycle through checkpoint {checkpoint}',
                'requested':resolve_stage_quotas(PATHS_PER_STAGE,len(self.data['specification']['goal_sequence']))[checkpoint-1],
                'status':'running','html_complete':False}
            self.data['stages'][key]={'report':report,'specification':spec,'rows':[]}
        return self.data['stages'][key],self.out/'stages'/f'stage_{checkpoint:02d}'

    def save(self):
        if self.json_writer is not None:self.json_writer.note(self.data['report'])
        stream_json(self.out/'run_manifest.json',self.data)
        if EXPORT_HTML:
            self.index(self.data,self.out,root=True)
            for key,section in self.data['stages'].items():
                self.index(section,self.out/'stages'/f'stage_{int(key):02d}')

    def index(self, section, directory, root=False):
        stages=[{'href':f'stages/stage_{int(key):02d}/index.html',
                 'label':f'Checkpoint {int(key)} · {len(stage["rows"])} prefix results'}
                for key,stage in self.data['stages'].items()] if root else []
        downloads=([(self.json_writer.main_name,'Packet sequences: one variant per path'),
                    (self.json_writer.colors_name,'Packet sequences: all color variants')]
                   if root and self.json_writer is not None else [])
        write_results_index(directory,section,stages=stages,back_url=None if root else '../../index.html',
                            json_files=downloads,report_url='run_manifest.json' if root else '../../run_manifest.json')

    def publish(self, found, checkpoint=None):
        section,directory=self.section(checkpoint)
        row=dict(found);row['export_state']='pending';section['rows'].append(row)
        path=directory/'paths'/f'path_{row["rank"]:06d}.html';path.parent.mkdir(parents=True,exist_ok=True)
        _,row_report=self.row_context(section,row)
        scope=row_report.get('result_scope','Complete candidate')
        preview='<!doctype html><meta charset="utf-8"><style>body{background:#09121f;color:#e4edf8;font:16px/1.6 system-ui;margin:30px}a{color:#61dbce}li{overflow-wrap:anywhere}</style>'
        preview+=f'<a href="../index.html">← Results</a><h1>{html.escape(scope)} · result {row["rank"]}</h1><p>Found cost: {row["cost"]}. Preview saved. Full colored graph export is pending; this page is replaced when it finishes.</p><ol>'
        preview+=''.join(f'<li>{html.escape(str(label))}</li>' for label in row['sequence'])+'</ol><p>Completed results remain available if the search stops.</p>'
        if EXPORT_HTML:path.write_text(preview,encoding='utf-8')
        self.save()                         # Durable BEFORE any expensive replay.
        if LIVE_EXPORT and (EXPORT_HTML or EXPORT_JSON and checkpoint is None):self.finish_row(section,directory,row)
        return row

    def row_context(self, section, row):
        """Replay an endpoint prefix against exactly its reached ordered goals."""
        specification=section['specification'];report=section['report']
        endpoint_results=(specification.get('result_endpoints')=='all_goals' or
                          report.get('result_endpoints')=='all_goals' or
                          report.get('search_mode')=='all_goals' or report.get('result_role')=='stage_prefix')
        sequence=specification.get('goal_sequence',[]);checkpoint=row.get('checkpoint')
        if not endpoint_results or checkpoint is None or not sequence:return specification,report
        if type(checkpoint) is not int or not 1<=checkpoint<=len(sequence):
            raise ValueError('Result checkpoint is outside the configured ordered goals.')
        specification={**specification,'goal_sequence':sequence[:checkpoint]}
        label=sequence[checkpoint-1].get('label',f'Goal {checkpoint}')
        report={**report,'goal_sequence':specification['goal_sequence'],'endpoint_checkpoint':checkpoint,
                'result_scope':f'Initial marking through goal {checkpoint}: {label}',
                'cost_scope':f'candidate history from initial marking through checkpoint {checkpoint}'}
        return specification,report

    def finish_row(self, section, directory, row):
        path=directory/'paths'/f'path_{row["rank"]:06d}.html'
        try:
            specification,report=self.row_context(section,row)
            shared=None
            if REUSE_EXPORT_GRAPH:
                key=(str(directory),len(specification.get('goal_sequence',[])))
                if key not in self.replay_graphs:self.replay_graphs[key]=replay_graph(specification)
                shared=self.replay_graphs[key]
            writer=self.json_writer if Path(directory)==self.out else None
            export_compact_page(path,row,report,specification,shared,writer)
            print(f'Saved result {row["rank"]}: {row["colored_variants"]} colored variants; HTML={EXPORT_HTML}; JSON={writer is not None}',flush=True)
        except BaseException as exc:
            row['export_state']='interrupted' if isinstance(exc,KeyboardInterrupt) else 'error'
            row['export_error']=str(exc);self.save();raise
        self.save()

    def complete(self, report):
        self.data['report'].update(report)
        for key,section in self.data['stages'].items():
            section['report']['status']='stage_complete'
            section['report']['requested_k_reached']=len(section['rows'])>=section['report']['requested']
        for section,directory in [(self.data,self.out)]+[(s,self.out/'stages'/f'stage_{int(k):02d}') for k,s in self.data['stages'].items()]:
            needs_json=self.json_writer is not None and Path(directory)==self.out
            if EXPORT_HTML or needs_json:
                for row in section['rows']:
                    if row.get('export_state')!='complete' or needs_json and row['rank'] not in self.json_writer.rows:
                        self.finish_row(section,directory,row)
            done=all(r.get('export_state')=='complete' for r in section['rows'])
            section['report']['html_complete']=EXPORT_HTML and done
            section['report']['export_status']='complete' if done else 'partial'
        if self.json_writer is not None:self.json_writer.finish(self.data['report'])
        self.save()
        self.close()


def compact_main(model_path, out, model_digest, source_digest):
    manifest=out/'run_manifest.json'
    model=Model(model_path,PAGE,DEFAULT_COST,TRANSITION_COSTS,PREFIX_COSTS,PATH_IDENTITY,COLOR_VARIANT_CLASSES)
    start=model.initial if START_MARKING is None else model.read_marking(START_MARKING)
    history=HISTORY_COSTS if COST_MODE=='pdf' else {}
    bounds={'cost':MAX_COST,'packets':MAX_PACKETS,'wait':MAX_WAIT_UNITS,'occurrences':MAX_OCCURRENCES}
    spec={'model_file':str(model_path),'page':model.page,'default_cost':DEFAULT_COST,'cost_overrides':TRANSITION_COSTS,
        'prefix_costs':PREFIX_COSTS,'path_identity':PATH_IDENTITY,'color_variant_classes':list(COLOR_VARIANT_CLASSES),'initial_marking':model.pretty(start),'goals':GOALS,
        'goal_match':GOAL_MATCH,'goal_empty_places':GOAL_EMPTY_PLACES,'goal_no_zero_cost_enabled':GOAL_NO_ZERO_COST_ENABLED,
        'goal_sequence':GOAL_SEQUENCE,'history_costs':history,'bounds':bounds,
        'result_endpoints':'all_goals' if SEARCH_MODE=='all_goals' else 'final'}
    quotas=resolve_stage_quotas(PATHS_PER_STAGE,len(GOAL_SEQUENCE)) if SEARCH_MODE=='staged' else None
    requested=min(K,quotas[-1]) if quotas is not None else K
    report={**spec,'status':'running','requested':requested,'configured_K':K,'requested_k_reached':False,'page':model.page,
        'model_sha256':model_digest,'source_sha256':source_digest,'export_source_sha256':source_digest,
        'cost_scope':'history from initial marking through the indicated ordered checkpoint' if SEARCH_MODE=='all_goals' else 'candidate history through final checkpoint',
        'result_scope':'Paths from initial marking through ordered goal endpoints' if SEARCH_MODE=='all_goals' else 'Complete lifecycle candidates',
        'search_mode':SEARCH_MODE,
        'paths_per_stage':PATHS_PER_STAGE if SEARCH_MODE=='staged' else None,
        'stage_quotas':list(quotas) if quotas is not None else None,
        'effective_stage_quotas':list(quotas[:-1]) + [requested] if quotas is not None else None,
        'stage_quota_scope':'total across all incoming prefixes' if SEARCH_MODE=='staged' else None,
        'global_shortest_guarantee':SEARCH_MODE in {'global','all_goals'},'graph_storage':GRAPH_STORAGE,'html_complete':False,
        'storage_settings':{'graph':GRAPH_STORAGE,'frontier':FRONTIER_STORAGE,'ram_budget_gb':RAM_BUDGET_GB,
            'pipeline_stages':True if SEARCH_MODE=='all_goals' else PIPELINE_STAGES,
            'reuse_export_graph':REUSE_EXPORT_GRAPH},'color_variant_limit':None}
    publisher=LivePublisher(out,report,spec)
    if GOAL_SEQUENCE and SEARCH_MODE in {'staged','all_goals'}:
        query=StagedDijkstra(model,start,GOAL_SEQUENCE,history,K if SEARCH_MODE=='all_goals' else PATHS_PER_STAGE,MAX_MARKINGS,
            MAX_EXPANDED_PREFIXES,MAX_QUEUE,SEARCH_SECONDS,bounds,output=out,
            all_endpoints=SEARCH_MODE=='all_goals')
        if EXPORT_STAGE_PAGES and SEARCH_MODE=='staged':query.on_stage_found=lambda checkpoint,row:publisher.publish(row,checkpoint)
        iterator=query.paths(requested)
    elif GOAL_SEQUENCE:
        query=CompactQueryGraph(model,start,GOAL_SEQUENCE,history,MAX_MARKINGS,
            MAX_EXPANDED_PREFIXES,MAX_QUEUE,SEARCH_SECONDS,bounds)
        query.work_directory=out/'_search_work';iterator=dijkstra_ordered_k_paths(query,requested)
    else:
        query=Reachability(model,start,GOALS,GOAL_MATCH,GOAL_EMPTY_PLACES,GOAL_NO_ZERO_COST_ENABLED,
            MAX_MARKINGS,MAX_EXPANDED_PREFIXES,MAX_QUEUE,SEARCH_SECONDS)
        iterator=dijkstra_k_paths(query,requested)
    interrupted=False
    try:
        for row in iterator:
            print(f'Found {row["rank"]}/{requested}: cost={row["cost"]}; visible firings={len(row["sequence"])}',flush=True)
            publisher.publish(row)
    except KeyboardInterrupt:interrupted=True
    finally:
        iterator.close()
        if hasattr(query,'close'):query.close()
    status='interrupted' if interrupted else query.stats['status']
    count=len(publisher.data['rows'])
    publisher.complete({**query.stats,'status':status,'requested_k_reached':count==requested,
                        'search_exhausted':SEARCH_MODE in {'global','all_goals'} and status=='exhausted'})
    print(f'Status={status}; results={count}/{requested}; folder={out}',flush=True)
    if EXPORT_HTML:print('Open:',out/'index.html',flush=True)
    return 0 if status in {'staged_complete','exhausted','found_k'} else 2


def main():
    if sys.version_info < (3, 11):
        raise ValueError('Use Python 3.11 or newer.')
    if type(K) is not int or K < 1:
        raise ValueError('K must be a positive requested result count.')
    if SEARCH_MODE not in {'global', 'staged', 'all_goals'}:
        raise ValueError("SEARCH_MODE must be 'all_goals', 'global' or 'staged'.")
    if SEARCH_MODE=='staged':
        resolve_stage_quotas(PATHS_PER_STAGE,len(GOAL_SEQUENCE))
    if GRAPH_STORAGE not in {'auto','memory','sqlite'}:raise ValueError('GRAPH_STORAGE must be auto, memory or sqlite.')
    if not isinstance(RAM_BUDGET_GB,(int,float)) or not math.isfinite(RAM_BUDGET_GB) or RAM_BUDGET_GB<0:
        raise ValueError('RAM_BUDGET_GB must be finite and nonnegative.')
    if type(GRAPH_CACHE_ENTRIES) is not int or GRAPH_CACHE_ENTRIES<1:raise ValueError('GRAPH_CACHE_ENTRIES must be positive.')
    if FRONTIER_STORAGE not in {'auto', 'memory', 'sqlite'}:
        raise ValueError('FRONTIER_STORAGE must be auto, memory or sqlite.')
    nonnegative_int(FRONTIER_MEMORY_PAIRS,'FRONTIER_MEMORY_PAIRS')
    for name, value in [('SQLITE_CACHE_MB',SQLITE_CACHE_MB)]:
        if type(value) is not int or value < 1:
            raise ValueError(name+' must be a positive integer.')
    for name, value in [('RECOMPUTABLE_CACHE_ENTRIES',RECOMPUTABLE_CACHE_ENTRIES),('RECOMPUTABLE_CACHE_ROWS',RECOMPUTABLE_CACHE_ROWS),
                        ('EXPORT_CACHE_ENTRIES',EXPORT_CACHE_ENTRIES),('EXPORT_CACHE_ROWS',EXPORT_CACHE_ROWS)]:
        nonnegative_int(value,name)
    if SEARCH_MODE in {'staged','all_goals'} and not GOAL_SEQUENCE:
        raise ValueError('Staged and all_goals search require GOAL_SEQUENCE; use global mode for alternative GOALS.')
    if COST_MODE not in {'pdf','static'}:
        raise ValueError("COST_MODE must be 'pdf' or 'static'.")
    if COST_MODE=='pdf' and not GOAL_SEQUENCE:
        raise ValueError('PDF costs require GOAL_SEQUENCE; use a single checkpoint entry for a single goal.')
    for name, value in [('MAX_MARKINGS',MAX_MARKINGS),('MAX_EXPANDED_PREFIXES',MAX_EXPANDED_PREFIXES),
                        ('MAX_QUEUE',MAX_QUEUE),('MAX_PROJECTED_MARKINGS',MAX_PROJECTED_MARKINGS),
                        ('MAX_BOUND_ANALYSIS_STATES',MAX_BOUND_ANALYSIS_STATES)]:
        nonnegative_int(value,name)
    if not math.isfinite(SEARCH_SECONDS) or SEARCH_SECONDS < 0:
        raise ValueError('SEARCH_SECONDS must be finite and nonnegative.')
    for name, flag in [('EXPORT_HTML',EXPORT_HTML),('EXPORT_JSON',EXPORT_JSON),('OVERWRITE',OVERWRITE),
                       ('INSPECT_ONLY',INSPECT_ONLY),('AUTOMATIC_COST_LAYERS',AUTOMATIC_COST_LAYERS),
                       ('COMPACT_RESULTS',COMPACT_RESULTS),('LIVE_EXPORT',LIVE_EXPORT),
                       ('EXPORT_STAGE_PAGES',EXPORT_STAGE_PAGES),('SAFE_K_DOMINANCE',SAFE_K_DOMINANCE),
                       ('LAZY_COST_EXPANSION',LAZY_COST_EXPANSION),
                       ('CONTRACT_ZERO_COST',CONTRACT_ZERO_COST),('INDEX_INPUT_GATES',INDEX_INPUT_GATES),
                       ('PIPELINE_STAGES',PIPELINE_STAGES),('REUSE_EXPORT_GRAPH',REUSE_EXPORT_GRAPH),
                       ('GOAL_NO_ZERO_COST_ENABLED',GOAL_NO_ZERO_COST_ENABLED)]:
        if type(flag) is not bool:
            raise ValueError(name+' must be Boolean.')
    if DIAGRAM_STYLE not in {'tcp','generic'} or len(LANE_NAMES)!=2:
        raise ValueError('Choose DIAGRAM_STYLE tcp/generic and two LANE_NAMES.')
    if type(VARIANTS_PER_BATCH) is not int or VARIANTS_PER_BATCH<1:
        raise ValueError('VARIANTS_PER_BATCH must be positive; it never limits exported variants.')
    if type(VARIANT_MENU_SIZE) is not int or VARIANT_MENU_SIZE<1:
        raise ValueError('VARIANT_MENU_SIZE must be a positive display page size.')
    if not LEFT_ACTOR_SUFFIX or not RIGHT_ACTOR_SUFFIX or LEFT_ACTOR_SUFFIX==RIGHT_ACTOR_SUFFIX:
        raise ValueError('Use two different nonempty actor suffixes for drawing.')
    run_started = perf_counter()
    model_path = Path(MODEL_FILE).expanduser().resolve()
    out = Path(RESULTS).expanduser().resolve()
    if out==HERE or HERE.is_relative_to(out) or model_path.is_relative_to(out):
        raise ValueError('Choose RESULTS separately from source/model files.')
    if out.exists() and any(p.name!='run.log' for p in out.iterdir()) and not OVERWRITE:
        raise FileExistsError('Results folder is not empty. Change RESULTS or set OVERWRITE=True.')
    model_digest = hashlib.sha256(model_path.read_bytes()).hexdigest()
    source_digest = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    if (COMPACT_RESULTS or SEARCH_MODE=='all_goals') and not INSPECT_ONLY:
        return compact_main(model_path,out,model_digest,source_digest)
    model = Model(model_path,PAGE,DEFAULT_COST,TRANSITION_COSTS,PREFIX_COSTS,PATH_IDENTITY,COLOR_VARIANT_CLASSES)
    start = model.initial if START_MARKING is None else model.read_marking(START_MARKING)
    if INSPECT_ONLY:
        print(json.dumps({'page':model.page,'places':model.names,'initial':model.pretty(start),
            'color_classes':{name:(list(model.classes[name]) if name in model.classes else {'components':list(parts)})
                             for name,parts in model.dimensions.items()},
            'color_variant_classes':list(model.variant_classes),
            'transitions':[{'name':r.name,'cost':r.cost,'priority':r.priority} for r in model.rules]},indent=2))
        return 0
    cost_policy = HISTORY_COSTS if COST_MODE=='pdf' else {}
    if GOAL_SEQUENCE:
        options = (model,start,GOAL_SEQUENCE,cost_policy)
        bounds = {'cost':MAX_COST,'packets':MAX_PACKETS,'wait':MAX_WAIT_UNITS,'occurrences':MAX_OCCURRENCES}
        if SEARCH_MODE == 'staged':
            graph = StagedDijkstra(*options,PATHS_PER_STAGE,MAX_MARKINGS,
                MAX_EXPANDED_PREFIXES,MAX_QUEUE,SEARCH_SECONDS,bounds,output=out)
            enumerate_paths = lambda query, count: query.paths(count)
        else:
            graph = CompactQueryGraph(*options,MAX_MARKINGS,
                MAX_EXPANDED_PREFIXES,MAX_QUEUE,SEARCH_SECONDS,bounds)
            graph.work_directory = out/'_search_work'
            enumerate_paths = dijkstra_ordered_k_paths
    else:
        graph = Reachability(model,start,GOALS,GOAL_MATCH,GOAL_EMPTY_PLACES,GOAL_NO_ZERO_COST_ENABLED,
                             MAX_MARKINGS,MAX_EXPANDED_PREFIXES,MAX_QUEUE,SEARCH_SECONDS)
        enumerate_paths = dijkstra_k_paths
    out.mkdir(parents=True,exist_ok=True)
    rows = []
    quotas = resolve_stage_quotas(PATHS_PER_STAGE,len(GOAL_SEQUENCE)) if SEARCH_MODE == 'staged' else None
    requested = min(K, quotas[-1]) if quotas is not None else K
    with (out/'paths.jsonl').open('w',encoding='utf-8') as stream:
        for row in enumerate_paths(graph,requested):
            rows.append(row)
            stream.write(json.dumps(row)+'\n');stream.flush()
            print(f"Found {row['rank']}/{requested}: cost={row['cost']}; visible firings={len(row['sequence'])}",flush=True)
    print(f"Search status={graph.stats['status']}; complete paths={len(rows)}/{requested}",flush=True)
    staged = isinstance(graph, StagedDijkstra)
    context_count = graph.state_count if staged else len(graph.states)
    physical_count = graph.physical_count if staged else len(graph.physical_states) if isinstance(graph, QueryGraph) else len(graph.states)
    report = {**graph.stats,'requested':requested,'configured_K':K,'requested_k_reached':len(rows)==requested,
        'search_exhausted':not staged and graph.stats['status']=='exhausted','page':model.page,
        'model_file':str(model_path),'model_sha256':model_digest,'source_sha256':source_digest,
        'places':len(model.places),'transitions':len(model.rules),'arcs':model.arc_count,
        'markings':context_count,'contexts':context_count,
        'search_peak_contexts':graph.stats.get('peak_contexts',context_count),
        'search_peak_physical_markings':graph.stats.get('peak_physical_markings',physical_count),
        'initial_marking':model.pretty(start),'goals':GOALS,'goal_match':GOAL_MATCH,
        'goal_empty_places':GOAL_EMPTY_PLACES,'goal_no_zero_cost_enabled':GOAL_NO_ZERO_COST_ENABLED,
        'path_identity':PATH_IDENTITY,'color_variant_classes':list(COLOR_VARIANT_CLASSES),'default_cost':DEFAULT_COST,'cost_overrides':TRANSITION_COSTS,
        'prefix_costs':PREFIX_COSTS,'zero_cost_firings':'internal; actual firings retained in export',
        'native_GreatSPN_used':False,'semantics':'discrete firings; explicit configured wait durations',
        'python':sys.version,'html_complete':False,'goal_sequence':GOAL_SEQUENCE,'search_mode':SEARCH_MODE,
        'paths_per_stage':PATHS_PER_STAGE if staged else None,
        'stage_quotas':list(quotas) if quotas is not None else None,
        'effective_stage_quotas':list(quotas[:-1]) + [requested] if quotas is not None else None,
        'stage_quota_scope':'total across all incoming prefixes' if staged else None,
        'global_shortest_guarantee':not staged,'color_variant_limit':None,
        'history_costs':cost_policy if GOAL_SEQUENCE else None,'cost_mode':COST_MODE,
        'bounds':getattr(graph,'bounds',{}),
        'resource_limits':{'seconds':SEARCH_SECONDS,'contexts':MAX_MARKINGS,
            'expanded_prefixes':MAX_EXPANDED_PREFIXES,'queue':MAX_QUEUE,
            'projected_markings':MAX_PROJECTED_MARKINGS,'bound_analysis_states':MAX_BOUND_ANALYSIS_STATES},
        'storage_settings':{'frontier':FRONTIER_STORAGE,'auto_spill_pairs':FRONTIER_MEMORY_PAIRS,
            'sqlite_cache_mb':SQLITE_CACHE_MB,'recomputable_cache_entries':RECOMPUTABLE_CACHE_ENTRIES,
            'recomputable_cache_rows':RECOMPUTABLE_CACHE_ROWS},
        'ranking':('configured quotas per checkpoint; shared multi-source Dijkstra ordered by cumulative cost; no global top-K guarantee'
                   if staged else 'globally shortest complete words; active Dijkstra queue ordered by accumulated cost only'),
        'automatic_cost_layers':False,
        'cost_scope':'candidate history through final checkpoint; readout and cleanup are not configured',
        'projection':'none; accumulated-cost-only Dijkstra over actual PNPRO firings'}
    specification = {'model_file':str(model_path),'page':model.page,'default_cost':DEFAULT_COST,
        'cost_overrides':TRANSITION_COSTS,'prefix_costs':PREFIX_COSTS,'path_identity':PATH_IDENTITY,'color_variant_classes':list(COLOR_VARIANT_CLASSES),
        'initial_marking':report['initial_marking'],'goals':GOALS,'goal_match':GOAL_MATCH,
        'goal_empty_places':GOAL_EMPTY_PLACES,'goal_no_zero_cost_enabled':GOAL_NO_ZERO_COST_ENABLED,
        'goal_sequence':GOAL_SEQUENCE,'history_costs':cost_policy if GOAL_SEQUENCE else None,
        'bounds':report['bounds']}
    stream_json(out/'search_summary.json',report)
    # Free search history, color pools and caches BEFORE any export replay.
    del graph,model,start
    gc.collect()
    report.update(export_source_sha256=source_digest,export_model_sha256=model_digest)
    if EXPORT_HTML:
        export_started = perf_counter()
        export_results(out,rows,report,specification)
        report['export_seconds'] = perf_counter()-export_started
        print('Open:',out/'index.html',flush=True)
    elif EXPORT_JSON:
        export_json_results(out,rows,report,specification)
    with (out/'paths.jsonl').open('w',encoding='utf-8') as stream:
        for row in rows:
            stream.write(json.dumps(row)+'\n')
    with (out/'paths.csv').open('w',newline='',encoding='utf-8') as stream:
        writer = csv.writer(stream)
        writer.writerow(['rank','minimum_cost','maximum_cost','visible_firings','sequence'])
        writer.writerows((r['rank'],r['cost'],r.get('cost_range',[r['cost'],'' if r.get('variant_costs_complete') is False else r['cost']])[1],
                          len(r['sequence']),' -> '.join(r['sequence'])) for r in rows)
    report['this_invocation_seconds'] = perf_counter()-run_started
    stream_json(out/'search_summary.json',report)
    print(f"Status={report['status']}; found={len(rows)}; export={report.get('export_status','disabled')}; results={out}",flush=True)
    if EXPORT_HTML and not report.get('html_complete'):
        return 3
    return 0 if report['requested_k_reached'] or report['search_exhausted'] or report['status']=='staged_complete' else 2

RESULTS_INDEX = r'''<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark">
<title>CPN paths · Results browser</title>
<style>
:root{--bg:#09121f;--panel:#111f31;--line:#294158;--fg:#e4edf8;--muted:#9db3cb;--accent:#61dbce}
*{box-sizing:border-box}html,body{height:100%;height:100dvh;margin:0}
body{display:flex;flex-direction:column;overflow:hidden;background:var(--bg);color:var(--fg);font:14px/1.6 system-ui,sans-serif}
button,input,select{font:inherit;background:#192c42;color:inherit;border:1px solid var(--line);border-radius:8px;padding:8px 12px}
button,a{cursor:pointer}button:hover,a:hover{border-color:var(--accent)}button:disabled{opacity:.45;cursor:default}a{color:var(--accent)}[hidden]{display:none!important}
header{flex:none;display:flex;align-items:center;gap:16px;padding:16px 22px;border-bottom:1px solid var(--line)}
header h1{font-size:22px;margin:0}header p{margin:2px 0 0;color:var(--muted)}header .heading{flex:1;min-width:0}
.layout{flex:1;min-height:0;display:grid;grid-template-columns:300px minmax(0,1fr);overflow:hidden}
aside{min-height:0;display:flex;flex-direction:column;border-right:1px solid var(--line);padding:18px;overflow:hidden}
.search{flex:none;display:grid;gap:10px}.search input,.search select{width:100%;min-width:0}#count{flex:none;color:var(--muted);margin:10px 0}
#list{flex:1;min-height:0;overflow:auto;overscroll-behavior:contain;padding-right:4px;scrollbar-gutter:stable}
#list a{display:block;border:1px solid var(--line);border-radius:10px;padding:12px;margin:0 0 9px;text-decoration:none;color:var(--fg);overflow-wrap:anywhere}
#list a.active{border-color:var(--accent);background:#163238}#list a:focus-visible{outline:2px solid var(--accent);outline-offset:-2px}
#list small{display:block;color:var(--muted);margin-top:4px}.links{flex:none;max-height:25vh;overflow:auto;border-top:1px solid var(--line);margin-top:12px;padding-top:10px}
.links a{display:block;font-size:12px;padding:3px 0}.links:empty{display:none}
main{min-width:0;min-height:0;display:flex;flex-direction:column;overflow:hidden;background:var(--bg)}
.toolbar{flex:none;display:flex;gap:12px;align-items:center;flex-wrap:wrap;border-bottom:1px solid var(--line);padding:10px 20px}
#selected-title{flex:1;font-weight:600}#selected-title small{display:block;color:var(--muted);font-weight:400}
iframe{flex:1;width:100%;min-height:0;border:0;display:block;background:var(--bg);color-scheme:dark}
#empty{padding:30px;color:var(--muted)}.notice{flex:none;padding:8px 20px;border-bottom:1px solid var(--line);color:#ffce91;font-size:12px}
@media(max-width:850px){header{padding:12px;gap:10px}header h1{font-size:17px}header p{font-size:12px}
.layout{grid-template-columns:minmax(130px,30%) minmax(0,1fr);grid-template-rows:minmax(0,1fr)}aside{padding:12px}
.search{grid-template-columns:minmax(0,1fr) minmax(100px,130px);gap:8px}#count{margin:5px 0}.links{display:none}.toolbar{padding:8px 12px}.notice{padding:6px 12px}}
</style></head><body>
<header><button id="back" type="button" aria-label="Go back">← Back</button><div class="heading"><h1 id="title">CPN paths</h1><p id="subtitle"></p></div><button id="refresh" type="button">Refresh results</button></header>
<div class="layout"><aside aria-label="Path navigation"><div class="search"><input id="query" aria-label="Search paths" placeholder="Search rank or transition"><select id="cost" aria-label="Filter cost"><option value="">All costs</option></select></div><p id="count">__INDEX_COUNT__</p><nav id="list" aria-label="Ranked paths" tabindex="0">__INDEX_LIST__</nav><div id="downloads" class="links"></div></aside>
<main aria-label="Selected path"><div id="notice" class="notice" hidden></div><div class="toolbar"><div id="selected-title">__INDEX_SELECTED__</div><a id="open-page" href="#" target="_blank" rel="noopener" hidden>Open report in new tab ↗</a></div><div id="empty" __INDEX_EMPTY__>No path reports are available yet. Refresh results as the search progresses.</div><iframe id="report-frame" name="probe-report" title="Packet exchange diagrams and colored variants" __INDEX_FRAME__></iframe></main></div>
<script type="application/json" id="index-data">__INDEX_DATA__</script>
<script>
'use strict';
const D=JSON.parse(document.getElementById('index-data').textContent),$=s=>document.querySelector(s);
const esc=x=>String(x).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const rows=new Map(D.rows.map(row=>[Number(row.rank),row]));let selected=null,frameUsed=false;
$('#report-frame').addEventListener('load',()=>{
  // Older saved reports may not implement ?embed=1. Adjust their view in
  // memory when same-origin access is available; never rewrite their files.
  try{const doc=$('#report-frame').contentDocument;if(!doc?.getElementById('content')||doc.getElementById('index-embedded-layout'))return;
    const style=doc.createElement('style');style.id='index-embedded-layout';
    style.textContent='html,body{height:100%;margin:0}body>header,.layout>aside{display:none!important}.layout{display:block!important;height:100%;min-height:0;overflow:hidden}main{height:100%;overflow:auto;max-width:none}';
    doc.head.appendChild(style);
  }catch(error){/* Separate-origin reports retain their own embedded view. */}
});
$('#title').textContent=D.title;$('#subtitle').textContent=`Status: ${D.status} · ${D.rows.length} / ${D.requested} results`;
if(D.stage_prefix||D.capped){$('#notice').hidden=false;$('#notice').textContent=[D.stage_prefix?'Intermediate checkpoint prefixes; complete lifecycle results are in the parent index.':'',D.capped?'Per-stage quotas can exclude globally shorter complete paths.':''].filter(Boolean).join(' ');}
for(const cost of [...new Set(D.rows.map(row=>row.cost))].sort((a,b)=>a-b)){const option=document.createElement('option');option.value=String(cost);option.textContent=`Cost ${cost}`;$('#cost').append(option);}
for(const link of [...D.stages,...D.downloads,...(D.report_url?[{href:D.report_url,label:'Run details (JSON)'}]:[])]){const a=document.createElement('a');a.href=link.href;a.textContent=link.label;$('#downloads').append(a);}
function markSelected(){for(const a of $('#list').querySelectorAll('a[data-rank]')){const yes=Number(a.dataset.rank)===selected;a.classList.toggle('active',yes);if(yes)a.setAttribute('aria-current','page');else a.removeAttribute('aria-current');}}
function list(){const query=$('#query').value.toLowerCase(),cost=$('#cost').value;
  const visible=D.rows.filter(row=>(cost===''||String(row.cost)===cost)&&`${row.rank} ${row.cost} ${row.endpoint} ${row.search}`.toLowerCase().includes(query));
  $('#count').textContent=`${visible.length} of ${D.rows.length} paths shown`;
  $('#list').innerHTML=visible.map(row=>`<a href="${esc(row.page)}?embed=1#r=${row.rank}" data-rank="${row.rank}" target="probe-report"><b>Path ${row.rank} · cost ${esc(row.cost)}</b><small>${row.variants==null?'Color export pending':esc(BigInt(row.variants).toLocaleString())+' colored variants'} · ${row.actions} visible actions</small>${row.endpoint?`<small>${esc(row.endpoint)}</small>`:''}<small>${esc(row.state)}</small></a>`).join('')||'<p>No paths match these filters.</p>';
  markSelected();
}
function backState(){const state=history.state;$('#back').disabled=!(state?.cpnResultsIndex&&(state.depth>0||state.canReturn)||D.back_url);}
function show(rank,push){const row=rows.get(Number(rank));if(!row)return;
  if(push&&selected!==Number(rank)){const depth=history.state?.cpnResultsIndex?(history.state.depth||0)+1:1;history.pushState({cpnResultsIndex:true,depth,canReturn:Boolean(history.state?.canReturn)},'','#r='+row.rank);}
  const changed=selected!==Number(rank);selected=Number(rank);markSelected();backState();if(!changed)return;
  $('#empty').hidden=true;$('#report-frame').hidden=false;$('#open-page').hidden=false;$('#open-page').href=row.page;
  $('#selected-title').innerHTML=`Path ${row.rank} · cost ${esc(row.cost)}<small>${esc(row.state)}${row.endpoint?' · '+esc(row.endpoint):''}</small>`;
  const url=new URL(row.page,location.href);url.searchParams.set('embed','1');url.hash='r='+row.rank;
  const frame=$('#report-frame');if(frame.src===url.href){frameUsed=true;return;}if(frameUsed){try{frame.contentWindow.location.replace(url.href);}catch(error){frame.src=url.href;}}else{frame.src=url.href;frameUsed=true;}
}
function route(){const rank=Number(new URLSearchParams(location.hash.slice(1)).get('r'));show(rows.has(rank)?rank:D.rows[0]?.rank,false);backState();}
$('#list').addEventListener('click',event=>{const a=event.target.closest('a[data-rank]');if(!a||event.ctrlKey||event.metaKey||event.shiftKey||event.altKey||event.button>0)return;event.preventDefault();show(Number(a.dataset.rank),true);});
$('#query').oninput=list;$('#cost').onchange=list;$('#refresh').onclick=()=>location.reload();
$('#back').onclick=()=>{if(history.state?.cpnResultsIndex&&history.state.depth>0)history.back();else if(D.back_url)location.href=D.back_url;else if(history.state?.canReturn)history.back();};
window.addEventListener('popstate',route);window.addEventListener('hashchange',route);
if(!history.state?.cpnResultsIndex)history.replaceState({cpnResultsIndex:true,depth:0,canReturn:history.length>1},'',location.href);
list();route();
</script></body></html>
'''


BROWSER = r'''<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark">
<title>CPN lifecycle paths · All colored variants</title>
<style>
:root{--bg:#09121f;--panel:#111f31;--line:#294158;--fg:#e4edf8;--muted:#9db3cb;--left:#61dbce;--right:#ffbe7a}
*{box-sizing:border-box}html,body{height:100%;height:100dvh}body{margin:0;display:flex;flex-direction:column;overflow:hidden;background:var(--bg);color:var(--fg);font:14px/1.6 system-ui,sans-serif}
header{flex:none;padding:18px 25px;border-bottom:1px solid var(--line);display:flex;gap:18px;align-items:center}
h1{font-size:23px;margin:0}h2{font-size:24px;margin:0 0 8px}h3{font-size:17px;margin:0 0 10px}h4{margin:18px 0 8px}
button,input,select{font:inherit;color:var(--fg);background:#192c42;border:1px solid var(--line);border-radius:8px;padding:8px 12px}
button,a,summary{cursor:pointer}button:hover{border-color:var(--left)}button:disabled{opacity:.55;cursor:default}a{color:var(--left)}
.layout{flex:1;min-height:0;display:grid;grid-template-columns:285px minmax(0,1fr);overflow:hidden}aside{padding:18px;border-right:1px solid var(--line);display:flex;flex-direction:column;min-height:0;overflow:hidden}
.search{flex:none;display:grid;gap:10px}.search input{width:100%;min-width:0}#count{flex:none}#list{flex:1;min-height:0;overflow:auto;margin-top:12px;overscroll-behavior:contain;scrollbar-gutter:stable}
#list a{display:block;text-decoration:none;color:var(--fg);padding:12px;border:1px solid var(--line);border-radius:10px;margin-bottom:9px;overflow-wrap:anywhere}
#list a.active{border-color:var(--left);background:#163238}#list small{display:block;margin-top:4px}main{padding:25px;min-width:0;min-height:0;overflow:auto;overscroll-behavior:contain;scrollbar-gutter:stable}
.muted,small{color:var(--muted)}.card{background:var(--panel);border:1px solid var(--line);border-radius:13px;padding:20px;margin:16px 0;overflow:auto}
.stats,.toolbar,.tabs{display:flex;gap:9px;flex-wrap:wrap;align-items:center}.stats span{padding:7px 12px;background:#192d43;border-radius:7px}
.representative{border-color:#6d5c98}.vary-key{display:inline-block;padding:3px 9px;border-radius:5px;background:#302444;color:#d1b2ff;border:1px solid #80649f;font-weight:600}.state-note{color:#b5d5d0}
.variant{content-visibility:auto;contain-intrinsic-size:auto 1000px}.variant-head{display:flex;justify-content:space-between;gap:12px;align-items:center;flex-wrap:wrap}
.variant h3{margin:0}.variant svg,.representative svg{width:100%;min-width:610px;display:block}.variant-tools{display:flex;gap:8px;margin-top:12px;flex-wrap:wrap}
svg text{font-family:ui-monospace,SFMono-Regular,Consolas,monospace}svg .packet{cursor:pointer}svg .packet:hover .packet-box{stroke:#d2ece9}
svg .packet:focus{outline:none}svg .packet:focus .packet-box{stroke:#fff;stroke-width:2}
code,pre,.mono{font-family:ui-monospace,SFMono-Regular,Consolas,monospace}.mono,pre{white-space:pre-wrap;overflow-wrap:anywhere}
table{width:100%;border-collapse:collapse;font-size:13px}td,th{padding:9px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top;overflow-wrap:anywhere}th{color:var(--muted)}
.notice{border-left:3px solid var(--right);padding-left:13px}.hint{max-width:850px}.tabs{margin:16px 0}.tabs .on{color:var(--left);border-color:var(--left)}
dialog{width:min(1120px,95vw);max-height:90vh;overflow:auto;background:var(--bg);color:var(--fg);border:1px solid #52758c;border-radius:14px;padding:24px}
dialog::backdrop{background:#02070dcc}.dialog-head{display:flex;justify-content:space-between;align-items:center;gap:15px;position:sticky;top:-24px;background:var(--bg);padding:12px 0;z-index:2}
.dialog-head h2{font-size:20px;margin:0}.state-buttons{display:flex;gap:7px;flex-wrap:wrap}.state-buttons button{padding:5px 9px}.mark-controls{display:flex;gap:16px;align-items:center;flex-wrap:wrap;margin-bottom:15px}
.variant-filters{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:14px}.variant-filters label,.variant-picker label{display:flex;flex-direction:column;gap:6px;color:var(--muted);font-size:13px}.variant-filters select,.variant-picker select{width:100%;min-width:0}.variant-picker{display:flex;gap:10px;align-items:end;flex-wrap:wrap}.variant-picker label{flex:1;min-width:260px}.variant-picker button{white-space:nowrap}#more{margin:15px 0;width:100%}.binding{font-size:12px}.pill{border:1px solid #39576c;border-radius:20px;padding:3px 10px;color:var(--muted)}
@media(max-width:850px){.layout{grid-template-columns:1fr;grid-template-rows:minmax(150px,30dvh) minmax(0,1fr)}aside{padding:12px;border-right:0;border-bottom:1px solid var(--line)}#count{margin:5px 0}.search{grid-template-columns:minmax(0,1fr) minmax(100px,130px)}main{padding:15px}dialog{padding:15px}.dialog-head{top:-15px}}
body.embedded>header,body.embedded aside{display:none}body.embedded .layout{grid-template-columns:minmax(0,1fr);grid-template-rows:minmax(0,1fr)}body.embedded main{padding:20px}
</style></head><body>
<header><button id="back">← Back</button><div><h1>CPN lifecycle paths · All colored variants</h1><div id="subtitle" class="muted"></div></div></header>
<div class="layout"><aside><div class="search"><input id="query" aria-label="Search paths" placeholder="Search rank or transition"><select id="cost" aria-label="Filter cost"><option value="">All costs</option></select></div><p id="count" class="muted"></p><nav id="list"></nav></aside>
<main><div id="status"></div><div id="content"></div><details class="card"><summary>Run details and reproducibility files</summary><pre id="report"></pre><p><a href="paths.csv">Ranked CSV</a> · <a href="paths.jsonl">Ranked JSONL</a> · <a href="execution_graphs.jsonl">Complete execution graphs and all-variant indexes</a> · <a href="markings.json">Markings</a></p></details></main></div>
<dialog id="inspector"><div class="dialog-head"><h2 id="inspect-title"></h2><button id="close-inspector" aria-label="Close details">Close ✕</button></div><div class="tabs" id="inspect-tabs"></div><div id="inspect-body"></div></dialog>
<script type="application/json" id="data">__DATA__</script>
<script>
'use strict';
const D=JSON.parse(document.getElementById('data').textContent),$=s=>document.querySelector(s);
if(new URLSearchParams(location.search).get('embed')==='1'&&window.self!==window.top)document.body.classList.add('embedded');
const esc=x=>String(x).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const number=x=>BigInt(x).toLocaleString(),names=D.display.lanes;
function downloadEmbedded(kind){
  let value,filename,type='application/json';
  if(kind==='graph'){value=JSON.stringify(D.paths[0]);filename='execution_graph.json';}
  else if(kind==='markings'){value=JSON.stringify({markings:D.markings,state_to_marking:D.state_markings,places:D.display.place_names});filename='markings.json';}
  else if(kind==='paths'){value=JSON.stringify({rank:D.paths[0].rank,cost:D.paths[0].cost,sequence:D.paths[0].sequence})+'\n';filename='paths.jsonl';}
  else{value='rank,cost,sequence\n'+D.paths[0].rank+','+D.paths[0].cost+','+JSON.stringify(D.paths[0].sequence.join(' -> '));filename='paths.csv';type='text/csv';}
  const link=document.createElement('a'),url=URL.createObjectURL(new Blob([value],{type}));
  link.href=url;link.download=filename;document.body.appendChild(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);
}
let active=null,baseActive=null,iterator=null,shown=[],shownOrdinals=[],observer=null,inspect=null,representative=null,variantMenuPage=0n,selectedVariant='all';
const rankedItems=D.paths.filter(p=>p.result_role!=='illustration_not_ranked'),illustrativeItems=D.paths.filter(p=>p.result_role==='illustration_not_ranked'),staged=D.report.search_mode==='staged';
$('#subtitle').textContent=`${D.report.page} · ${rankedItems.length} ${staged?'staged candidates':'ranked examples'} · ${illustrativeItems.length} illustrations · all symbolic color variants`;
$('#report').textContent=JSON.stringify(D.report,null,2);
$('#status').innerHTML=(staged?'<p class="notice">Each checkpoint shares one Dijkstra queue across all incoming prefixes and retains up to the configured stage cap in cumulative-cost order. The cap is total per stage, not per parent. Candidate numbers do not claim global top-K coverage. All compatible colored variants are retained.</p>':'')+(D.report.requested_k_reached?'':`<p class="notice">${esc(D.report.status)}: ${rankedItems.length}/${D.report.requested} requested results. ${D.report.status==='staged_complete'?'All retained branches finished within the per-stage word quotas.':D.report.search_exhausted?'The search frontier was exhausted.':'This is a partial search.'}</p>`);
for(const c of [...new Set(D.paths.map(p=>p.cost))].sort((a,b)=>a-b)){const o=document.createElement('option');o.value=c;o.textContent=`Cost ${c}`;$('#cost').append(o);}
function visible(e){return e.label===undefined?e.cost>0:e.label!==null;}
function marking(id){const key=D.state_markings?.[String(id)]??String(id);return D.markings[key]||{};}
function rank(){return Number(new URLSearchParams(location.hash.slice(1)).get('r'))||Number(D.display.default_rank)||1;}
function flagTitle(d){return d.flags==='NONE'?'No control flags':d.flags.split('|').join(', ');}
function humanValue(value){
  const terms={
    'IRS':'attacker initial sequence number (IRS)',
    'ISS':'server initial sequence number (ISS)',
    'ISS+1':'server ISN + 1','ISS+2':'server ISN + 2',
    'RCV.NXT':'next byte expected by server (RCV.NXT)',
    'RCV.NXT-1':'one before next byte expected by server (RCV.NXT-1)',
    'RCV.NXT-2':'two before next byte expected by server (RCV.NXT-2)',
    'RCV.NXT+RCV.WND':'right edge of server receive window (RCV.NXT+RCV.WND)',
    'RCV.NXT < SEQ < RCV.NXT+RCV.WND':'inside server receive window (RCV.NXT < SEQ < RCV.NXT+RCV.WND)',
    'SEQ > RCV.NXT+RCV.WND':'beyond right edge of server receive window (SEQ > RCV.NXT+RCV.WND)',
    'Old SEQ/end below RCV.NXT':'old segment: sequence and end precede server RCV.NXT',
    'Beyond SND.NXT':'beyond server next send sequence number (SND.NXT)',
    'Older than bounded ACK history':'older than the server accepted ACK history',
  };
  return terms[value]||String(value).replace('Offending SEG.SEQ+data+', 'received sequence number + payload length + ');
}
function ttlDescription(value){return value==='TTL_NIDS_ONLY'?'TTL_NIDS_ONLY · reaches NIDS, expires before Linux':value==='TTL_REACHES_SERVER'?'TTL_REACHES_SERVER · reaches NIDS and Linux':value||'not assigned by model';}
function checksumDescription(value){return value==='CHECKSUM_VALID'?'CHECKSUM_VALID · correct':value==='CHECKSUM_INVALID'?'CHECKSUM_INVALID · incorrect':value||'not modeled in this run';}
function headerFields(d){
  const set=new Set(d.flags==='NONE'?[]:d.flags.split('|'));
  const flags=['SYN','ACK','FIN','RST'].filter(f=>set.has(f)).join(', ')||'none';
  const ack=d.ack_field===null||d.ack_field===undefined?'not specified':humanValue(d.ack_field);
  const payload=d.payload==='0/37 (projected)'?'0 or 37 bytes (unspecified)':`${d.payload} bytes`;
  return [...(d.tuple?[['Four tuple',d.tuple]]:[]),...(d.actor===0?[['TTL scope',ttlDescription(d.ttl)]]:[]),['Checksum',checksumDescription(d.checksum)],['Delivery',d.delivery==='dpi_only'?'NIDS only; Linux not reached':d.actor===1?'NIDS → attacker':d.actor===0?'NIDS → Linux server':d.delivery||'not assigned'],['Flags',flags],['Sequence number',humanValue(d.seq)],
          ['Acknowledgment number',ack+(set.has('ACK')?'':' (ignored; ACK flag not set)')],
          ['Payload length',payload]];
}
function packetSummary(p){if(!p._humanSummary){
  const steps=p.sequence.map(()=>new Set());for(const e of p.edges){if(visible(e)){const d=p.packets[e.packet];
    if(d?.flags)steps[p.nodes[e.from].position].add(`${d.actor===null?'':names[d.actor]+': '}${flagTitle(d)}`);}}
  p._humanSummary=steps.map((s,i)=>s.size?[...s].join(' / '):p.sequence[i].split(' [')[0]).join(' → ');
}return p._humanSummary;}
function list(){const q=$('#query').value.toLowerCase(),c=$('#cost').value;
const rows=D.paths.filter(p=>(c===''||String(p.cost)===c)&&(`${p.rank} ${packetSummary(p)} ${p.sequence.join(' ')}`.toLowerCase().includes(q)));
$('#count').textContent=`${rows.length} results shown`;
$('#list').innerHTML=rows.map(p=>`<a href="#r=${p.rank}" class="${p.rank===rank()?'active':''}"><b>${p.result_role==='illustration_not_ranked'?esc(p.title||'Color illustration'):'Path '+p.rank}</b> · cost ${p.cost}<small>${number(p.variants.count)} colored packet variants</small><small>${esc(packetSummary(p))}</small></a>`).join('');}

// Enumerate ALL accepted bound words from the exported exact automaton.
// Rendering batches change only DOM work; no variant is sampled or discarded.
function* variants(v){const stack=[{node:v.root,word:[]}];while(stack.length){const here=stack.pop(),s=v.states[here.node];
if(s.goal)yield here.word;for(let i=s.next.length-1;i>=0;i--){const [action,target]=s.next[i];stack.push({node:target,word:[...here.word,action]});}}}

function adjacency(p){if(!p._adj){p._adj=p.nodes.map(()=>[]);p.edges.forEach((e,i)=>p._adj[e.from].push(i));}return p._adj;}
function compatible(p,word){
  // Retain connected WHOLE executions matching this entire bound packet word.
  const adj=adjacency(p),seen=new Set([p.root]),todo=[p.root],edges=[],reverse=new Map(),goals=[];
  while(todo.length){const n=todo.pop();if(p.nodes[n].goal){if(p.nodes[n].position===word.length)goals.push(n);continue;}
    for(const i of adj[n]){const e=p.edges[i];if(visible(e)&&e.action!==word[p.nodes[n].position])continue;
      edges.push(i);if(!reverse.has(e.to))reverse.set(e.to,[]);reverse.get(e.to).push(e.from);
      if(!seen.has(e.to)){seen.add(e.to);todo.push(e.to);}}}
  const live=new Set(goals),back=[...goals];while(back.length){for(const from of reverse.get(back.pop())||[]){if(!live.has(from)){live.add(from);back.push(from);}}}
  return {nodes:[...live].sort((a,b)=>a-b),edges:edges.filter(i=>live.has(p.edges[i].from)&&live.has(p.edges[i].to)),goals};
}
function wrap(s,width=76){const out=[];let t=String(s);while(t.length>width){let k=t.lastIndexOf(' ',width);if(k<width/2)k=width;out.push(t.slice(0,k));t=t.slice(k).trimStart();}out.push(t);return out;}
function textLines(lines,x,y,color='#e4edf8',size=14){return lines.map((line,i)=>`<text x="${x}" y="${y+i*20}" fill="${color}" font-size="${size}">${esc(line)}</text>`).join('');}
function descriptions(p,g,step){return [...new Set(g.edges.filter(i=>visible(p.edges[i])&&p.nodes[p.edges[i].from].position===step).map(i=>p.edges[i].packet))].map(i=>p.packets[i]);}
function fieldVariations(p){
  if(!p._fieldValues){p._fieldValues=p.sequence.map(()=>new Map());
    for(const e of p.edges){if(!visible(e))continue;const d=p.packets[e.packet];if(!d?.flags)continue;
      const fields=p._fieldValues[p.nodes[e.from].position];
      for(const [field,value] of headerFields(d)){if(!fields.has(field))fields.set(field,new Set());fields.get(field).add(value);}}
  }return p._fieldValues;
}
const TCP_STATE_NAMES=['TCP_LISTEN','TCP_NEW_SYN_RECV','TCP_SYN_RECV','TCP_SYN_SENT','TCP_ESTABLISHED','TCP_FIN_WAIT1','TCP_FIN_WAIT2','TCP_CLOSE_WAIT','TCP_CLOSING','TCP_LAST_ACK','TCP_TIME_WAIT','TCP_CLOSE'];
const stateCache=new Map();
function serverState(p,node){if(D.display.style!=='tcp')return '';const id=p.nodes[node].state;if(!stateCache.has(id)){
  const mark=marking(id),states=TCP_STATE_NAMES.filter(name=>(mark[name==='TCP_ESTABLISHED'?name:name+'_SERVER']||'0')!=='0');
  stateCache.set(id,states.length===1?states[0]:states.length?'['+states.join(' + ')+']':'');
}return stateCache.get(id);}
function packetPhase(p,g,step){
  if(!g._phaseAdj){g._phaseAdj=p.nodes.map(()=>[]);for(const i of g.edges)g._phaseAdj[p.edges[i].from].push(i);g._phases=new Map();}
  if(g._phases.has(step))return g._phases.get(step);
  const sends=g.edges.filter(i=>visible(p.edges[i])&&p.nodes[p.edges[i].from].position===step),pairs=new Map(),changes=new Map();
  function change(i){const e=p.edges[i],a=serverState(p,e.from),b=serverState(p,e.to);
    if(a&&b&&a!==b)changes.set(i,{from:e.from,to:e.to,edge:i,before:a,after:b});}
  for(const i of sends){const e=p.edges[i],before=serverState(p,e.from),todo=[e.to],seen=new Set(todo);change(i);
    while(todo.length){const n=todo.pop(),out=g._phaseAdj[n];
      if(p.nodes[n].goal||out.some(j=>visible(p.edges[j]))){
        const after=serverState(p,n);if(before&&after){const key=JSON.stringify([before,after]);
          if(!pairs.has(key))pairs.set(key,{before,after,from:e.from,to:n});}}
      for(const j of out){const next=p.edges[j];if(visible(next))continue;change(j);
        if(!seen.has(next.to)){seen.add(next.to);todo.push(next.to);}}
    }
  }
  const result={sends,pairs:[...pairs.values()].sort((a,b)=>(a.before+a.after).localeCompare(b.before+b.after)),changes:[...changes.values()]};
  g._phases.set(step,result);return result;
}
function serverLines(p,g,step,exact=false){
  const phase=packetPhase(p,g,step);if(!phase.pairs.length)return [];
  if(exact){const first=p.edges[phase.sends[0]],chain=[serverState(p,first.from)];let n=first.to;
    const visited=new Set();while(!visited.has(n)){visited.add(n);const state=serverState(p,n);
      if(state&&state!==chain[chain.length-1])chain.push(state);
      const next=g._phaseAdj[n].find(i=>!visible(p.edges[i]));if(next===undefined)break;n=p.edges[next].to;}
    if(chain.length===1)chain.push(chain[0]);return ['Server: '+chain.join(' → ')];
  }
  return phase.pairs.map(pair=>'Server'+(phase.pairs.length>1?' (possible)':'')+': '+pair.before+' → '+pair.after);
}
function pathMetrics(p,g){
  // A complete bound word has no positive-cost cycles: visible edges advance
  // its position. Hidden zero-cost cycles are retained and do not change cost.
  if(g._metrics)return g._metrics;
  const allowed=new Set(g.edges),adj=adjacency(p),dist=new Map([[p.root,0]]),parent=new Map([[p.root,null]]),heap=[[0,p.root]];
  function push(v){heap.push(v);for(let i=heap.length-1;i;){const q=(i-1)>>1;if(heap[q][0]<=v[0])break;heap[i]=heap[q];heap[q]=v;i=q;}}
  function pop(){const v=heap[0],last=heap.pop();if(heap.length){heap[0]=last;for(let i=0;;){let q=i,l=2*i+1,r=l+1;if(l<heap.length&&heap[l][0]<heap[q][0])q=l;if(r<heap.length&&heap[r][0]<heap[q][0])q=r;if(q===i)break;[heap[i],heap[q]]=[heap[q],heap[i]];i=q;}}return v;}
  while(heap.length){const [cost,n]=pop();if(cost!==dist.get(n))continue;
    for(const i of adj[n]){if(!allowed.has(i))continue;const e=p.edges[i],next=cost+e.cost;
      if(next<(dist.get(e.to)??Infinity)){dist.set(e.to,next);parent.set(e.to,{from:n,edge:i});push([next,e.to]);}}}
  const goals=g.goals.filter(n=>dist.has(n)).sort((a,b)=>dist.get(a)-dist.get(b)||a-b);if(!goals.length)throw Error('No completed execution in this variant.');
  const goal=goals[0],edges=[];for(let n=goal;parent.get(n)!==null;){const link=parent.get(n);edges.push(link.edge);n=link.from;}edges.reverse();
  const max=new Map([[p.root,0]]),todo=[p.root],queued=new Set(todo);for(let head=0;head<todo.length;head++){const n=todo[head];queued.delete(n);
    for(const i of adj[n]){if(!allowed.has(i))continue;const e=p.edges[i],next=max.get(n)+e.cost;if(next>(max.get(e.to)??-Infinity)){max.set(e.to,next);if(!queued.has(e.to)){todo.push(e.to);queued.add(e.to);}}}}
  const components={N:0,A:0,W:0,T:0};for(const i of edges)for(const key of Object.keys(components))components[key]+=p.edges[i].components?.[key]??(key==='N'&&visible(p.edges[i])&&p.packets[p.edges[i].packet]?.kind!=='wait'?1:0);
  return g._metrics={min:dist.get(goal),max:goals.reduce((value,n)=>Math.max(value,max.get(n)),-Infinity),components,
    exact:{nodes:[p.root,...edges.map(i=>p.edges[i].to)],edges,goals:[goal]}};
}
function costText(a,b=a){return a===b?String(a):`${a}–${b}`;}
function componentText(c){return ['N','A','W','T'].map(k=>`${k}=${c[k]}`).join(' · ');}
function checkpointHistory(p,g){
  const rows=new Map();for(const n of g.goals){const snapshots=p.nodes[n].annotations||[];if(snapshots.length)rows.set(JSON.stringify(snapshots),snapshots);}
  if(!rows.size)return '';
  const table=snapshots=>`<table><thead><tr><th>Checkpoint</th><th>Captured colors</th><th>Compared with previous capture</th></tr></thead><tbody>${snapshots.map(a=>`<tr><td>${esc(a.label||'Goal '+(a.goal_index+1))}</td><td>${Object.entries(a.colors||{}).map(([key,value])=>`${esc(key)}: <span class="mono">${esc(typeof value==='string'?value:JSON.stringify(value))}</span>`).join('<br>')||'—'}</td><td>${Object.entries(a.reuse||{}).map(([key,value])=>`${esc(key)}: <b>${esc(value)}</b>`).join('<br>')||'First capture'}</td></tr>`).join('')}</tbody></table>`;
  const histories=[...rows.values()];return `<section class="card"><h4>Goal checkpoints and color reuse</h4><p class="muted">Each table follows one complete, correlated history. “Different” describes the modeled color identities.</p>${histories.length===1?table(histories[0]):`<details><summary>${histories.length} distinct checkpoint histories for this bound sequence</summary>${histories.map((h,i)=>`<h4>History ${i+1}</h4>${table(h)}`).join('')}</details>`}</section>`;
}
function chooseRepresentative(p){
  const g={nodes:p.nodes.map((_,i)=>i),edges:p.edges.map((_,i)=>i),goals:p.nodes.map((n,i)=>n.goal?i:-1).filter(i=>i>=0)},metrics=pathMetrics(p,g),exact=metrics.exact;
  const word=exact.edges.filter(i=>visible(p.edges[i])).map(i=>p.edges[i].action);
  if(metrics.min!==p.cost)throw Error('Representative minimum cost does not match ranked cost.');
  let node=p.variants.root,ordinal=1n;
  for(const action of word){let found=false;for(const [candidate,target] of p.variants.states[node].next){
      if(candidate===action){node=target;found=true;break;}ordinal+=BigInt(p.variants.states[target].count);}
    if(!found)throw Error('Representative is missing from complete colored variants.');}
  if(!p.variants.states[node].goal)throw Error('Representative word is incomplete.');
  return {word,ordinal:String(ordinal),graph:exact,metrics};
}
function incarnationColor(n){return ['#9db3cb','#55d7c6','#ffc06a','#b795f5','#76aaff'][Math.max(0,Number(n)||0)%5];}
function isnTextColor(name){
  const palette={red:'#ff6b6b',blue:'#80bfff',pink:'#ffc0cb',purple:'#c4a3ff'};
  return palette[String(name).toLowerCase()]||'#e4edf8';
}
function isnIdentityRows(p,g,step){
  // Use whole concrete edge markings, including sends without IRS/ISS
  // bindings. Keep pairs together when this bound word has alternatives.
  const scalar=value=>/^<([A-Za-z_]\w*)>$/.exec(value||'')?.[1]||null,pairs=new Map();
  for(const i of g.edges){const e=p.edges[i];
    if(!visible(e)||p.nodes[e.from].position!==step)continue;
    const before=marking(p.nodes[e.from].state),after=marking(p.nodes[e.to].state);
    const a=scalar(after.A_IRS_ATTACKER)||scalar(before.A_IRS_ATTACKER);
    const s=scalar(after.R_ISS_SERVER)||scalar(before.R_ISS_SERVER);
    if(a||s)pairs.set(JSON.stringify([a,s]),[a,s]);
  }
  const rows=[];
  for(const [index,[a,s]] of [...pairs.values()].entries()){
    if(pairs.size>1)rows.push({text:`ISN identity alternative ${index+1}`});
    if(a)rows.push({text:`Attacker ISN = "${a}"`,field:'Attacker ISN',isn:a,isnRole:'attacker'});
    if(s)rows.push({text:`Server ISN = "${s}"`,field:'Server ISN',isn:s,isnRole:'server'});
  }
  return rows;
}
function bindingValues(action){return Object.fromEntries([...action.matchAll(/([A-Za-z_]\w*)=<([A-Za-z_]\w*)>/g)].map(m=>[m[1],m[2]]));}
function chooseRelation(value,a,b){return value==='all'||(a&&b&&a!=='0'&&b!=='0'&&(value==='same'?a===b:a!==b));}
function filterSelection(){return {checksum:$('#filter-checksum').value,four_tuple:$('#filter-four-tuple').value,attacker_isn:$('#filter-attacker-isn').value,server_isn:$('#filter-server-isn').value,ttl:$('#filter-ttl').value,ttl_relation:$('#filter-ttl-relation').value};}
function filterGoal(node,mask,f){
  const captures=(node.annotations||[]).filter(x=>x.colors),first=captures[0]?.colors||{},last=captures.at(-1)?.colors||{};
  for(const field of ['four_tuple','attacker_isn','server_isn'])if(!chooseRelation(f[field],captures.length>1?first[field]:null,last[field]))return false;
  if(f.checksum==='invalid'&&!(mask&16))return false;
  if(f.checksum==='valid'&&(!(mask&32)||(mask&16)||(mask&64)))return false;
  const a=mask&3,b=(mask>>2)&3,nidsA=Boolean(a&2),nidsB=Boolean(b&2);
  if(f.ttl==='nids'&&!(nidsA||nidsB))return false;
  if(f.ttl==='server'&&(nidsA||nidsB))return false;
  if(f.ttl_relation==='same'&&!(a&&b&&a===b))return false;
  if(f.ttl_relation==='different'&&!(a&&b&&a!==b))return false;
  if(f.ttl_relation==='first'&&!(nidsA&&!nidsB))return false;
  if(f.ttl_relation==='second'&&!(!nidsA&&nidsB))return false;
  if(f.ttl_relation==='both'&&!(nidsA&&nidsB))return false;
  return true;
}
function variantsForGraph(p){
  const adj=adjacency(p);
  function closure(seeds){const seen=new Set(seeds),todo=[...seeds];while(todo.length){for(const i of adj[todo.pop()]){const e=p.edges[i];if(!visible(e)&&!seen.has(e.to)){seen.add(e.to);todo.push(e.to);}}}return [...seen].sort((a,b)=>a-b);}
  const first=closure([p.root]),subsets=[first],ids=new Map([[first.join(','),0]]),states=[];
  for(let i=0;i<subsets.length;i++){const subset=subsets[i],targets=new Map();for(const n of subset)for(const ei of adj[n]){const e=p.edges[ei];if(!visible(e))continue;if(!targets.has(e.action))targets.set(e.action,new Set());targets.get(e.action).add(e.to);}
    const next=[];for(const action of [...targets.keys()].sort()){const reached=closure(targets.get(action)),key=reached.join(',');if(!ids.has(key)){ids.set(key,subsets.length);subsets.push(reached);}next.push([action,ids.get(key)]);}
    states.push({goal:subset.some(n=>p.nodes[n].goal),next});}
  for(let i=states.length-1;i>=0;i--)states[i].count=String((states[i].goal?1n:0n)+states[i].next.reduce((sum,[a,t])=>sum+BigInt(states[t].count),0n));
  return {root:0,states,count:states[0]?.count||'0'};
}
function applyColorFilters(p,f){
  if(Object.values(f).every(v=>v==='all'))return p;
  // Keep the actual execution graph, TTL scopes and checksum history together. This
  // preserves correlations even when the same packet word has hidden histories.
  const adj=adjacency(p),nodes=[],edges=[],reverse=[],ids=new Map(),todo=[];
  function intern(base,mask){const key=base*128+mask;if(!ids.has(key)){const id=nodes.length;ids.set(key,id);nodes.push({...p.nodes[base],goal:false,base_node:base,ttl_mask:mask});reverse.push([]);todo.push([base,mask,id]);}return ids.get(key);}
  const root=intern(p.root,0),goals=[];
  for(let head=0;head<todo.length;head++){
    const [base,mask,from]=todo[head],node=p.nodes[base];
    if(node.goal){if(filterGoal(node,mask,f)){nodes[from].goal=true;goals.push(from);}continue;}
    for(const i of adj[base]){const e=p.edges[i],d=p.packets[e.packet];let nextMask=mask;
      if(visible(e)&&d?.actor===0&&d.ttl){const inc=Number(d.incarnation);if(inc===1||inc===2){const bit=d.ttl==='TTL_NIDS_ONLY'?2:1;nextMask|=bit<<((inc-1)*2);}}
      if(visible(e)&&d?.actor===0&&d.kind==='packet')nextMask|=d.checksum==='CHECKSUM_INVALID'?16:d.checksum==='CHECKSUM_VALID'?32:64;
      const to=intern(e.to,nextMask);edges.push({...e,from,to});reverse[to].push(from);
    }
  }
  if(!goals.length)return {...p,nodes:[],edges:[],root:0,variants:{root:0,states:[],count:'0'},_filtered:true};
  const live=new Set(goals),back=[...goals];while(back.length)for(const n of reverse[back.pop()])if(!live.has(n)){live.add(n);back.push(n);}
  const kept=[...live].sort((a,b)=>a-b),remap=new Map(kept.map((n,i)=>[n,i]));
  const view={...p,nodes:kept.map(n=>nodes[n]),edges:edges.filter(e=>live.has(e.from)&&live.has(e.to)).map(e=>({...e,from:remap.get(e.from),to:remap.get(e.to)})),root:remap.get(root),_filtered:true};
  // Cached adjacency/metrics from the source graph never belong to this view.
  delete view._adj;delete view._fieldValues;delete view._humanSummary;
  const finalCosts=view.nodes.filter(n=>n.goal).map(n=>n.total_cost).filter(Number.isFinite);
  if(finalCosts.length){view.cost=Math.min(...finalCosts);view.cost_range=[Math.min(...finalCosts),Math.max(...finalCosts)];}
  view.variants=variantsForGraph(view);return view;
}
function wordAt(v,ordinal){
  let index=BigInt(ordinal),node=v.root;const word=[];if(index<1n||index>BigInt(v.count))throw Error('Variant outside range');
  while(true){const state=v.states[node];if(state.goal){if(index===1n)return word;index--;}
    let moved=false;for(const [action,target] of state.next){const count=BigInt(v.states[target].count);if(index>count){index-=count;continue;}word.push(action);node=target;moved=true;break;}if(!moved)throw Error('Invalid variant index');}
}
function shortVariant(word){const ttl=new Set(),checksums=new Set(),tuples=[],irs=[],iss=[];for(const action of word){const b=bindingValues(action);if(b.CHECKSUM)checksums.add(b.CHECKSUM==='CHECKSUM_INVALID'?'invalid':'valid');if(b.TTL)ttl.add(b.TTL==='TTL_NIDS_ONLY'?'NIDS-only':'server');for(const [key,values] of [['FOUR',tuples],['IRS',irs],['ISS',iss]])if(b[key]&&values.at(-1)!==b[key])values.push(b[key]);}
  return [`TTL: ${[...ttl].join('+')||'unassigned'}`,checksums.size?'Checksum: '+[...checksums].join('+'):'',tuples.join('→'),irs.join('→'),iss.join('→')].filter(Boolean).join(' · ');
}
function updateVariantMenu(){
  const count=BigInt(active.variants.count),size=BigInt(D.display.variant_menu_size||200),start=variantMenuPage*size+1n,end=count<start+size-1n?count:start+size-1n;
  const options=['<option value="all">Show all matching variants</option>'];
  for(let i=start;i<=end;i++){const word=wordAt(active.variants,i);options.push(`<option value="${i}">Variant ${number(i)} · ${esc(shortVariant(word))}</option>`);}
  if(selectedVariant!=='all'&&(BigInt(selectedVariant)<start||BigInt(selectedVariant)>end))options.push(`<option value="${selectedVariant}">Selected variant ${number(selectedVariant)}</option>`);
  $('#variant-select').innerHTML=options.join('');$('#variant-select').value=selectedVariant;
  $('#variant-page-label').textContent=count?`Choices ${number(start)}–${number(end)} of ${number(count)}`:'No matching variants';
  $('#variant-prev').disabled=variantMenuPage===0n;$('#variant-next').disabled=end>=count;
}
function startVariantList(selected='all'){
  if(observer)observer.disconnect();shown=[];shownOrdinals=[];$('#variants').innerHTML='';selectedVariant=selected;
  const count=BigInt(active.variants.count);
  iterator=(function*(){if(selected!=='all'){const ordinal=BigInt(selected);yield {word:wordAt(active.variants,ordinal),ordinal};return;}for(let ordinal=1n;ordinal<=count;ordinal++)yield {word:wordAt(active.variants,ordinal),ordinal};})();
  appendBatch();if(observer)observer.observe($('#more'));
}
function applyCurrentFilters(){
  if(observer)observer.disconnect();active=applyColorFilters(baseActive,filterSelection());variantMenuPage=0n;selectedVariant='all';
  const count=BigInt(active.variants.count);$('#matching-count').textContent=`${number(count)} of ${number(baseActive.variants.count)} colored variants match`;
  if(count){representative=chooseRepresentative(active);$('#representative-wrap').innerHTML=representativeCard(active);}else{representative=null;$('#representative-wrap').innerHTML='<section class="card notice">No colored variants match these filters.</section>';}
  updateVariantMenu();startVariantList();
}
function variantControls(){const rel=(id,label)=>`<label>${label}<select id="${id}"><option value="all">Any</option><option value="same">Same across incarnations</option><option value="different">Different across incarnations</option></select></label>`;
  return `<section class="card"><h3>Filter colored variants</h3><div class="variant-filters">${rel('filter-four-tuple','Four-tuple')}${rel('filter-attacker-isn','Attacker ISN')}${rel('filter-server-isn','Server ISN')}<label>Attacker checksum<select id="filter-checksum"><option value="all">Any checksum status</option><option value="valid">All attacker checksums valid</option><option value="invalid">Includes an invalid checksum</option></select></label><label>TTL delivery<select id="filter-ttl"><option value="all">Any TTL scopes</option><option value="nids">Includes NIDS-only traffic</option><option value="server">Server-reaching attacker traffic only</option></select></label><label>TTL across incarnations<select id="filter-ttl-relation"><option value="all">Any relationship</option><option value="same">Same TTL scopes used</option><option value="different">Different TTL scopes used</option><option value="first">NIDS-only in first incarnation only</option><option value="second">NIDS-only in second incarnation only</option><option value="both">NIDS-only in both incarnations</option></select></label></div><p class="muted hint">Identity filters compare the first and last ESTABLISHED snapshots. TTL comparison uses the set of scopes used by attacker packets in each incarnation. Checksum filtering applies to attacker packets. Filters combine with AND and preserve complete executions.</p><p id="matching-count" class="muted"></p><div class="variant-picker"><label>Choose a colored variant<select id="variant-select"></select></label><button id="variant-prev">Previous choices</button><span id="variant-page-label" class="muted"></span><button id="variant-next">Next choices</button><button id="reset-filters">Reset filters</button></div></section>`;
}

function diagram(p,word,g,index){
  let y=130,parts=[];const uid=`r${p.rank}v${index}`,isTcp=D.display.style==='tcp',middle=D.display.middlebox||'NIDS';
  const incarnations=[...new Set(g.edges.filter(i=>visible(p.edges[i])).map(i=>Number(p.packets[p.edges[i].packet]?.incarnation)||0))].sort((a,b)=>a-b);
  for(let step=0;step<word.length;step++){
    const ds=descriptions(p,g,step),actor=ds[0]?.actor,inc=Number(ds[0]?.incarnation)||0,color=incarnationColor(inc);
    const varying=fieldVariations(p)[step],details=[];
    for(const [i,d] of ds.entries())if(d.flags){if(ds.length>1)details.push({text:`Header alternative ${i+1}`});for(const [field,value] of headerFields(d))for(const text of wrap(`${field}: ${value}`))details.push({text,field,changed:(varying.get(field)?.size||0)>1});}
    const [name,binding='']=word[step].split(' [');
    const body=[...(isTcp?isnIdentityRows(p,g,step):[]),...(details.length?details:[...wrap(name),...wrap(binding?'['+binding:'[no color variables]')].map(text=>({text})))];
    const states=serverLines(p,g,step,index<0),phase=packetPhase(p,g,step);
    if(states.length){body.push({text:''});for(const line of states)for(const text of wrap(line))body.push({text,state:true,stateChanged:phase.changes.length>0});}
    const wait=ds[0]?.kind==='wait',limited=ds[0]?.ttl==='TTL_NIDS_ONLY'||ds[0]?.delivery==='dpi_only';
    const badChecksum=actor===0&&!limited&&ds[0]?.checksum==='CHECKSUM_INVALID';
    const actionEdges=g.edges.filter(i=>visible(p.edges[i])&&p.nodes[p.edges[i].from].position===step);
    for(const label of new Set(actionEdges.map(i=>{const e=p.edges[i];return `Cost +${e.cost}${e.components?' · '+componentText(e.components):''}`;})))body.push({text:label});
    if(limited)body.push({text:`${middle} sees this packet; TTL expires before Linux; no Linux reply.`});
    if(badChecksum)body.push({text:'Linux discards this packet: invalid TCP checksum; no TCP reply.'});
    if(wait)body.push({text:`Explicit waiting: ${ds[0].duration??ds[0].wait??'?'} time units`});
    const height=54+body.length*20,arrowY=y+30,x1=actor===1?910:90,x2=actor===1?90:910;
    parts.push(`<g class="packet incarnation-${inc}" data-incarnation="${inc}" tabindex="0" role="button" aria-label="Inspect action ${step+1}, incarnation ${inc}" data-variant="${index}" data-step="${step}"><title>Click for packet fields, TTL, markings and processing</title><rect x="46" y="${y-16}" width="908" height="${height+100}" rx="12" fill="${color}" fill-opacity=".055" stroke="${color}" stroke-opacity=".3"/><rect x="46" y="${y-16}" width="5" height="${height+100}" rx="2" fill="${color}"/><rect class="packet-box" x="155" y="${y+53}" width="690" height="${height}" rx="10" fill="#14283b" stroke="${color}" stroke-opacity=".55"/><text x="64" y="${y+12}" fill="${color}" font-size="12">${step+1}</text><text x="166" y="${y+7}" fill="${color}" font-size="12">${inc?'Incarnation '+inc:'Unassigned context'}</text><text x="500" y="${y+7}" text-anchor="middle" fill="${color}" font-size="17" font-weight="600">${esc(wait?'Wait':ds[0]?.flags?flagTitle(ds[0]):'Visible action')}</text>`);
    const marker=`url(#${uid}-inc-${inc})`;
    if(wait)parts.push(`<text x="500" y="${arrowY+4}" text-anchor="middle" fill="${color}" font-size="14">◷ explicit wait</text>`);
    else if(actor===null||actor===undefined)parts.push(`<line x1="90" y1="${arrowY}" x2="910" y2="${arrowY}" stroke="${color}" stroke-dasharray="5 5"/>`);
    else if(isTcp){
      parts.push(`<line class="nids-hop" x1="${x1}" y1="${arrowY}" x2="500" y2="${arrowY}" stroke="${color}" stroke-width="2.5" marker-end="${marker}"/><circle cx="500" cy="${arrowY}" r="4" fill="${color}"/>`);
      if(limited)parts.push(`<line class="ttl-expiry" x1="505" y1="${arrowY}" x2="584" y2="${arrowY}" stroke="${color}" stroke-width="2" stroke-dasharray="4 4"/><path d="M580 ${arrowY-5}l10 10m0-10l-10 10" stroke="${color}" stroke-width="2"/><text x="610" y="${arrowY+4}" fill="${color}" font-size="12">TTL expires · Linux not reached</text>`);
      else parts.push(`<line class="endpoint-hop" x1="505" y1="${arrowY}" x2="${x2}" y2="${arrowY}" stroke="${color}" stroke-width="2.5" marker-end="${marker}"/>`);
    }else parts.push(`<line x1="${x1}" y1="${arrowY}" x2="${x2}" y2="${arrowY}" stroke="${color}" stroke-width="2.5" marker-end="${marker}"/>`);
    parts.push(body.map((row,i)=>{const baseline=y+78+i*20;return `<g${row.changed?` class="vary-field" data-changing-field="${esc(row.field)}"`:''}>${row.changed?`<title>This field varies across successful colored variants.</title><rect x="168" y="${baseline-15}" width="660" height="20" rx="3" fill="#302444"/>`:''}<text${row.isnRole?` class="isn-color" data-isn-role="${row.isnRole}" data-isn-color="${esc(row.isn)}"`:''} x="174" y="${baseline}" fill="${row.isnRole?isnTextColor(row.isn):row.changed?'#d1b2ff':row.state?(row.stateChanged?'#9bdfbd':'#9db3cb'):'#e4edf8'}" font-size="14"${row.isnRole?' font-weight="700"':row.changed?' font-weight="600"':''}>${esc(row.text)}</text></g>`;}).join(''),`<text x="174" y="${y+height+40}" fill="#9db3cb" font-size="11">Click for details</text></g>`);
    y+=height+120;
  }
  const finalY=y+8,endStates=[...new Set(g.goals.map(n=>serverState(p,n)).filter(Boolean))],endpoint=endStates.length?'Server: '+endStates.join(' / ')+' · target reached':'Target reached';
  const defs=incarnations.map(inc=>`<marker id="${uid}-inc-${inc}" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto"><path d="M0 0L8 4L0 8Z" fill="${incarnationColor(inc)}"/></marker>`).join('');
  const legend=incarnations.map((inc,i)=>`<rect x="${190+i*235}" y="64" width="13" height="13" rx="2" fill="${incarnationColor(inc)}"/><text x="${212+i*235}" y="76" fill="${incarnationColor(inc)}" font-size="13">${inc?'Connection incarnation '+inc:'Unassigned context'}</text>`).join('');
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1000 ${finalY+55}" role="img" aria-label="${index<0?'Representative packet sequence':'Colored variant'}"><defs>${defs}</defs><style>text{font-family:ui-monospace,SFMono-Regular,Consolas,monospace}</style><text x="90" y="32" text-anchor="middle" fill="#dbe8f7" font-size="18">${esc(names[0])}</text>${isTcp?`<rect x="451" y="8" width="98" height="38" rx="7" fill="#243648" stroke="#94a9c0"/><text x="500" y="32" text-anchor="middle" fill="#e6eef9" font-size="18">${esc(middle)}</text><line class="nids-lifeline" x1="500" y1="92" x2="500" y2="${finalY}" stroke="#7d8fa6" stroke-dasharray="3 6"/>`:''}<text x="910" y="32" text-anchor="middle" fill="#dbe8f7" font-size="18">${esc(names[1])}</text>${legend}<line x1="90" y1="92" x2="90" y2="${finalY}" stroke="#536c84" stroke-dasharray="5 6"/><line x1="910" y1="92" x2="910" y2="${finalY}" stroke="#536c84" stroke-dasharray="5 6"/>${parts.join('')}<text x="500" y="${finalY+24}" text-anchor="middle" fill="#9bdfbd" font-size="14">${esc(endpoint)}</text></svg>`;
}

function appendBatch(){if(!active||!iterator)return;let html='';for(let n=0;n<D.display.batch;n++){
  const next=iterator.next();if(next.done){iterator=null;break;}const {word,ordinal}=next.value,index=shown.length;shown.push(word);shownOrdinals.push(String(ordinal));
  const g=compatible(active,word);if(!g.goals.length)throw Error('A filtered variant has no complete correlated execution.');const metrics=pathMetrics(active,g);
  html+=`<section class="card variant" id="variant-${index+1}"><div class="variant-head"><h3>Colored variant ${number(ordinal)}</h3><span class="pill">${word.length} visible actions · cost ${costText(metrics.min,metrics.max)}</span></div><p class="muted">Minimum-cost execution: ${componentText(metrics.components)}</p>${checkpointHistory(active,g)}${diagram(active,word,g,index)}<div class="variant-tools"><button data-variant="${index}" data-step="-1" data-tab="markings">Initial marking</button><button data-variant="${index}" data-step="${word.length}" data-tab="markings">Endpoint markings</button><button data-variant="${index}" data-step="-1" data-tab="internal">Internal firing alternatives</button></div></section>`;
 }
 $('#variants').insertAdjacentHTML('beforeend',html);
 const target=selectedVariant==='all'?BigInt(active.variants.count):1n,done=BigInt(shown.length)>=target;if(done)iterator=null;
 $('#variant-count').textContent=`${number(shown.length)} of ${number(target)} ${selectedVariant==='all'?'matching variants':'selected variant'} rendered${done?' · all shown':''}`;
 $('#more').disabled=!iterator;$('#more').textContent=iterator?`Show next ${D.display.batch} variants`:'All selected variants shown';
}

function representativeCard(p){
  const changing=fieldVariations(p).some(fields=>[...fields.values()].some(values=>values.size>1));
  return `<section class="card representative" id="representative"><div class="variant-head"><h3>Representative packet sequence</h3><span class="pill">Matching variant ${number(representative.ordinal)} of ${number(p.variants.count)}</span></div><p class="hint muted">One complete successful exchange. The full list, including this variant, follows below.</p><p>${changing?'<span class="vary-key">Highlighted header fields change across colored variants</span>':'No displayed header field changes across the successful colored variants.'}</p><p class="hint muted">Server annotations include packet processing up to the next transmission. The representative follows one actual execution; other diagrams list possible before/after outcomes when processing can branch.</p><p><b>Cost ${representative.metrics.min}</b> · ${componentText(representative.metrics.components)}</p>${checkpointHistory(p,representative.graph)}${diagram(p,representative.word,representative.graph,-1)}<div class="variant-tools"><button data-variant="-1" data-step="-1" data-tab="markings">Initial marking</button><button data-variant="-1" data-step="${representative.word.length}" data-tab="markings">Endpoint marking</button><button data-variant="-1" data-step="-1" data-tab="internal">Processing trace</button></div><details><summary>How this representative is selected</summary><p>Dijkstra selects one complete successful execution with minimum total weighted cost. Zero-cost internal processing remains in the trace. Ties follow the exported edge order. Its packet fields belong to one connected execution. This display selection does not change Dijkstra ranking, costs, or the full set of colored variants.</p></details></section>`;
}
function render(){
  if(observer)observer.disconnect();list();baseActive=D.paths.find(p=>p.rank===rank())||D.paths[0];active=baseActive;shown=[];shownOrdinals=[];iterator=null;representative=null;
  if(!active){$('#content').innerHTML='<section class="card">No goal paths were found. Inspect the run details.</section>';return;}
  const illustration=active.result_role==='illustration_not_ranked',title=illustration?(active.title||'Color-variant illustration'):`Path ${active.rank}`;
  $('#content').innerHTML=`<h2>${title}</h2>${illustration?'<p class="notice"><b>Fixed-word replay, not an additional shortest-path rank.</b> SEQ/ACK profiles are fixed by the explicit illustration constraints; tuple, ISN and TTL colors vary. Use the filters below to inspect NIDS-only traffic.</p>':''}<div class="stats"><span>Minimum candidate-history cost <b>${active.cost}</b></span>${active.cost_range?`<span>All variants: ${costText(...active.cost_range)}</span>`:''}<span>${active.sequence.length} visible firings</span><span><b>${number(active.variants.count)}</b> colored variants</span></div>${variantControls()}<div id="representative-wrap"></div><section class="card"><h3>Matching colored variants</h3><p class="hint muted">Every diagram shows Attacker → NIDS → Linux server. One packet passing the middlebox is counted once. TTL_NIDS_ONLY traffic stops before Linux. Background bands and arrow colors identify connection incarnations. Bold ISN labels show the concrete color identities for each packet; they do not imply the attacker has already learned the server ISN.</p><p class="hint muted">Dropdown filters retain correlated complete executions. All variants remain in the export; batches and dropdown pages only limit the amount displayed at once.</p><details><summary>Exact visible firing word</summary><pre>${esc(active.sequence.join('\n'))}</pre></details><p id="variant-count" class="muted"></p></section><div id="variants"></div><button id="more"></button>`;
  for(const id of ['filter-four-tuple','filter-attacker-isn','filter-server-isn','filter-ttl','filter-ttl-relation','filter-checksum'])$('#'+id).onchange=applyCurrentFilters;
  $('#variant-select').onchange=()=>startVariantList($('#variant-select').value);
  $('#variant-prev').onclick=()=>{if(variantMenuPage>0n){variantMenuPage--;updateVariantMenu();}};
  $('#variant-next').onclick=()=>{const size=BigInt(D.display.variant_menu_size||200);if((variantMenuPage+1n)*size<BigInt(active.variants.count)){variantMenuPage++;updateVariantMenu();}};
  $('#reset-filters').onclick=()=>{for(const id of ['filter-four-tuple','filter-attacker-isn','filter-server-isn','filter-ttl','filter-ttl-relation','filter-checksum'])$('#'+id).value='all';applyCurrentFilters();};
  $('#more').onclick=appendBatch;
  if('IntersectionObserver' in window)observer=new IntersectionObserver(entries=>{if(entries.some(e=>e.isIntersecting))appendBatch();},{rootMargin:'400px'});
  applyCurrentFilters();
}

function stateButton(s,label){return `<button data-state="${s}">${esc(label||'M'+s)}</button>`;}
function inspectPacket(index,step,tab='packet'){
  const word=index<0?representative.word:shown[index],g=index<0?representative.graph:compatible(active,word),nodes=g.nodes;
  const packetEdges=g.edges.filter(i=>visible(active.edges[i])&&active.nodes[active.edges[i].from].position===step);
  let selected=step<0?active.nodes[active.root].state:step>=word.length?active.nodes[g.goals[0]].state:active.nodes[active.edges[packetEdges[0]].from].state;
  inspect={p:active,word,g,index,step,packetEdges,tab,selected,zeros:false};
  $('#inspect-title').textContent=`Path ${active.rank} · ${index<0?'representative':'variant '+number(shownOrdinals[index]||index+1)} · ${step<0?'initial state':step>=word.length?'endpoint':`action ${step+1}`}`;
  renderInspector();if(!$('#inspector').open)$('#inspector').showModal();
}
function serverProcessing(x){
  const lines=serverLines(x.p,x.g,x.step,x.index<0);if(!lines.length)return '';
  const phase=packetPhase(x.p,x.g,x.step);
  return `<section class="card state-note"><h4>Server TCP state processing</h4>${lines.map(line=>`<p class="mono">${esc(line)}</p>`).join('')}<p class="muted">From just before this send through processing before the next visible action, or the endpoint. Unchanged states are shown explicitly.</p>${phase.changes.length?`<details><summary>Intermediate server state changes</summary><p class="muted">Each row is an actual model firing. Rows from alternative branches are not one combined execution.</p><table><thead><tr><th>Before</th><th>After</th></tr></thead><tbody>${phase.changes.map(change=>`<tr><td>${esc(change.before)} ${stateButton(x.p.nodes[change.from].state)}</td><td>${esc(change.after)} ${stateButton(x.p.nodes[change.to].state)}</td></tr>`).join('')}</tbody></table></details>`:'<p class="muted">No TCP state change during this processing interval.</p>'}</section>`;
}
function renderInspector(){const x=inspect,p=x.p;
  $('#inspect-tabs').innerHTML=[['packet','Action details'],['markings','Markings'],['internal','Internal firings']].map(([key,title])=>`<button data-inspect-tab="${key}" class="${x.tab===key?'on':''}">${title}</button>`).join('');
  if(x.tab==='packet'){
    const ds=descriptions(p,x.g,x.step);
    $('#inspect-body').innerHTML=(x.step>=0&&x.step<x.word.length?`<h3>Packet headers</h3>${ds.map(d=>`<section class="card"><b>${esc(d.kind==='wait'?'Explicit wait':d.actor===null?'Visible transition':names[d.actor]+' → '+(D.display.middlebox||'NIDS')+(d.delivery==='dpi_only'?' (TTL expires before Linux)':' → '+names[1-d.actor]))}</b>${d.flags?`<table><tbody>${headerFields(d).map(([field,value])=>`<tr><th>${esc(field)}</th><td>${esc(value)}</td></tr>`).join('')}</tbody></table>`:''}</section>`).join('')}${serverProcessing(x)}<details><summary>CPN mapping (advanced)</summary><pre>${esc(x.word[x.step])}</pre>${ds.map(d=>`<p class="mono muted">${esc(d.profiles)}</p>`).join('')}</details><h4>Before and after sending this packet</h4><p class="muted">Each row is an actual connected firing. Click a state to inspect its complete marking.</p><table><thead><tr><th>Before</th><th>After</th><th>Cost</th></tr></thead><tbody>${x.packetEdges.map(i=>{const e=p.edges[i];return `<tr><td>${stateButton(p.nodes[e.from].state)}</td><td>${stateButton(p.nodes[e.to].state)}</td><td>${e.cost}${e.components?'<br>'+esc(componentText(e.components)):''}${e.ordinary===undefined?'':'<br>'+(e.ordinary?'ordinary progress':'departure')}${e.repeated_attacker_packet===undefined?'':'<br>'+(e.repeated_attacker_packet?'Identical to previous attacker packet (W=1)':'W=0')}${e.decision?'<br>Decision: '+esc(e.decision)+(e.new_decision?' (new)':' (seen)'):''}</td></tr>`;}).join('')}</tbody></table>`:'<p>Select a packet arrow to inspect its exact fields. Initial and endpoint token details are in the Markings tab.</p>');
  }else if(x.tab==='markings'){
    const states=[...new Set(x.g.nodes.map(i=>p.nodes[i].state))].sort((a,b)=>a-b),stored=marking(x.selected),m=x.zeros&&D.display.place_names?Object.fromEntries(D.display.place_names.map(name=>[name,stored[name]||'0'])):stored;
    const options=states.map(s=>`<option value="${s}" ${s===x.selected?'selected':''}>M${s}${x.g.goals.some(n=>p.nodes[n].state===s)?' · goal':''}</option>`).join('');
    $('#inspect-body').innerHTML=`<p class="muted">This is one exact whole marking, never a mixture of tokens from different variants. ${x.index<0?'The selector follows the selected representative execution.':'The selector includes all markings on successful executions of this bound packet sequence.'}</p><div class="mark-controls"><label>Marking <select id="state-select">${options}</select></label><label><input type="checkbox" id="zeros" ${x.zeros?'checked':''}> Include empty places</label></div><h3>Exact ${x.zeros?'':'nonzero '}marking M${x.selected}</h3><table><thead><tr><th>Place</th><th>Tokens</th></tr></thead><tbody>${Object.entries(m).filter(([k,v])=>x.zeros||v!=='0').map(([k,v])=>`<tr><td>${esc(k)}</td><td class="mono">${esc(v)}</td></tr>`).join('')}</tbody></table>`;
  }else{
    const edges=x.g.edges.filter(i=>!visible(p.edges[i]));
    $('#inspect-body').innerHTML=`<p class="muted">${x.index<0?'Zero-cost firings of the selected representative execution, in chronological order.':'All zero-cost firing alternatives belonging to successful executions of this complete bound packet sequence. Connected edges preserve correlations. Cycles remain cycles; repetitions are not unfolded into infinitely many duplicate diagrams.'}</p><table><thead><tr><th>Visible actions so far</th><th>Before</th><th>Transition and binding</th><th>After</th></tr></thead><tbody>${edges.map(i=>{const e=p.edges[i];return `<tr><td>${p.nodes[e.from].position}</td><td>${stateButton(p.nodes[e.from].state)}</td><td class="mono">${esc(e.action)}</td><td>${stateButton(p.nodes[e.to].state)}</td></tr>`;}).join('')}</tbody></table>`;
  }
}
$('#content').addEventListener('click',e=>{const b=e.target.closest('[data-variant]');if(b)inspectPacket(Number(b.dataset.variant),Number(b.dataset.step),b.dataset.tab||'packet');});
$('#content').addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){const b=e.target.closest('.packet');if(b){e.preventDefault();inspectPacket(Number(b.dataset.variant),Number(b.dataset.step));}}});
$('#inspector').addEventListener('click',e=>{const t=e.target.closest('[data-inspect-tab]'),s=e.target.closest('[data-state]');if(t){inspect.tab=t.dataset.inspectTab;renderInspector();}else if(s){inspect.selected=Number(s.dataset.state);inspect.tab='markings';renderInspector();}});
$('#inspector').addEventListener('change',e=>{if(e.target.id==='state-select'){inspect.selected=Number(e.target.value);renderInspector();}else if(e.target.id==='zeros'){inspect.zeros=e.target.checked;renderInspector();}});
$('#close-inspector').onclick=()=>$('#inspector').close();
$('#query').oninput=list;$('#cost').onchange=list;$('#back').onclick=()=>{if(D.display.back_url){const url=new URL(D.display.back_url,location.href);url.hash='r='+active.rank;location.href=url.href;}else if(history.length>1)history.back();else location.hash='r=1';};
window.addEventListener('hashchange',()=>{if($('#inspector').open)$('#inspector').close();render();});render();
</script></body></html>
'''


class TeeLog:
    def __init__(self, console, logfile):self.console,self.logfile=console,logfile
    def write(self, text):
        self.console.write(text);self.logfile.write(text)
        if '\n' in text:self.logfile.flush()
        return len(text)
    def flush(self):self.console.flush();self.logfile.flush()
    def __getattr__(self, name):return getattr(self.console,name)


def run_logged():
    out=Path(RESULTS).expanduser().resolve();model=Path(MODEL_FILE).expanduser().resolve()
    if out==HERE or HERE.is_relative_to(out) or model.is_relative_to(out):
        raise ValueError('Choose RESULTS separately from source/model files.')
    out.mkdir(parents=True,exist_ok=True)
    stdout,stderr=sys.stdout,sys.stderr
    with (out/'run.log').open('a',encoding='utf-8',buffering=1) as log:
        sys.stdout,sys.stderr=TeeLog(stdout,log),TeeLog(stderr,log)
        try:
            if SEARCH_MODE=='staged':
                quotas=resolve_stage_quotas(PATHS_PER_STAGE,len(GOAL_SEQUENCE))
                scope=f'up to {min(K,quotas[-1])} COMPLETE paths through ALL stable goals; stage quotas={list(quotas)}'
            else:
                scope=(f'K={K} TOTAL across ordered goal endpoints; independent stage cap unused'
                       if SEARCH_MODE=='all_goals' else f'K={K} final paths; no stage cap')
            pipeline=True if SEARCH_MODE=='all_goals' else PIPELINE_STAGES
            print(f'Engine: RAM-first Dijkstra; mode={SEARCH_MODE}; {scope}; graph={GRAPH_STORAGE}; '
                  f'frontier={FRONTIER_STORAGE}; RAM spill trigger={RAM_BUDGET_GB:g} GiB; merged stage queues={pipeline}',flush=True)
            return main()
        except BaseException:
            import traceback
            traceback.print_exc();raise
        finally:sys.stdout,sys.stderr=stdout,stderr


if __name__ == "__main__":
    raise SystemExit(run_logged())
