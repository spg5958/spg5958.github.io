#!/usr/bin/env python3
"""Generic PNPRO simulation and k-shortest probes, with ISN-only variants.

ONE FILE: settings, parser, simulator, Dijkstra, HTML and ALL-variant JSON export.
Python 3.11+ standard library only. Unsupported constructs raise an error.
Read Model.successors(), Reachability, then dijkstra_k_paths().

Default probe identity keeps EVERY non-ISN color binding: SEQ/window profiles,
ACK profiles, flags and data-length profiles therefore define different probes.
Only a consistent renaming within ISN_COLOR_DOMAINS can remain a variant.
ISN equality/reuse across packets is preserved; colors are never independently
erased per packet. Internal firings are fully explored. The included PNPRO
now selects one initial ISN per side nondeterministically before TCP packets.
Its three colors per side yield nine correlated ISN variants per TCP probe.

Replace the previous pnpro_paths.py beside its existing model/ folder and run
python3 pnpro_paths.py. This writes results_semantic/ and changes the meaning
of K to K semantic probes, so old ranks and variant IDs cannot be reused.
For another net, edit MODEL_FILE, goals, costs and ISN_COLOR_DOMAINS below;
domains absent from that net are ignored, and all its other bindings count.
Reference-only JSON remains compatible: unresolved SEQ/ACK may be null;
the HTML and execution_graphs.jsonl retain their exact symbolic choices.
JSON export writes tcp_probes.jsonl with the first valid ISN variant of each
ranked probe, preserving its original identifier and fields. All ISN variants
are written to tcp_probes_color_variants.jsonl.
"""
from pathlib import Path

# ====================== 1. MODEL AND K-SHORTEST QUERY ======================
HERE = Path(__file__).resolve().parent
MODEL_FILE = HERE / "model" / "tcp_no_checksum_listening.PNPRO"
PAGE = "CPN"                            # None selects the only GSPN page.
K = 1000
USE_EXACT_GOAL_DISTANCES = True          # Dijkstra costs on the full reachable net.
                                        # False = plain uniform-cost enumeration
                                        # for small independent comparisons.
PATH_IDENTITY = "semantic"               # Default: only consistent ISN renamings group.
                                        # "bindings": every bound word is a result.
                                        # "transitions": LEGACY; hides header choices.
ISN_COLOR_DOMAINS = ("L_ISN", "R_ISN")    # ONLY these scalar domains may be renamed.
                                        # Every other domain stays in probe identity.
START_MARKING = None                    # None = saved PNPRO marking.
                                        # A dict supplies a FULL new marking;
                                        # unlisted places then start empty.

# ======================= 2. ENDPOINT REQUIREMENTS ========================
GOALS = [{"TCP_ESTABLISHED": 1, "HANDSHAKE_DONE_SERVER": 1,
          "A_READY_ATTACKER": 1, "RL_EMPTY_NETWORK": 1}]
                                        # OR between dicts; AND inside a dict.
GOAL_MATCH = "exact"                    # Equality on LISTED places only.
GOAL_EMPTY_PLACES = [
    "P_LR_NETWORK", "P_SYN_ACK_RL_NETWORK", "P_ACK_RL_NETWORK",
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

# ========================== 3. FIRING COSTS ==============================
DEFAULT_COST = 0                        # Internal processing costs zero.
TRANSITION_COSTS = {}                    # Exact names, e.g. {"Work": 2, "Move": 0}.
PREFIX_COSTS = {"PACKET_SEND_": 1}        # Count packet sends in BOTH directions.
# Zero-cost transitions are always INTERNAL: fired, but omitted from path words.

# ===================== 4. RESULTS AND PRESENTATION =======================
RESULTS = HERE / "results_semantic"
EXPORT_HTML = True
EXPORT_JSON = True                     # Independent of EXPORT_HTML.
OVERWRITE = False
DIAGRAM_STYLE = "tcp"                   # "tcp" or "generic" (same generic search).
LANE_NAMES = ("Attacker", "Linux server")
LEFT_ACTOR_SUFFIX = "_ATTACKER"          # Drawing only; NEVER determines costs.
RIGHT_ACTOR_SUFFIX = "_SERVER"
VARIANTS_PER_BATCH = 20                 # Browser rendering batch; NOT a result limit.

# ========================== 5. JSON OUTPUT ==============================
JSON_STYLE = "auto"                    # auto | tcp | generic
                                        # auto recognizes the included TCP model;
                                        # other nets get generic firing/marking JSON.
JSON_INCLUDE_METADATA = False          # TCP: False = only your reference fields.
                                        # True restores the earlier replay format.
EXPORT_JSON_NO_COLOR_VARIANTS = True    # ONE valid variant/probe: tcp_probes.jsonl.
                                        # Requires EXPORT_JSON; keeps all distinct
                                        # semantic probes, not just unique bodies.
JSON_PROGRESS_EVERY = 25000             # Progress only; never a variant cutoff.

# TCP JSON deployment fields; None = supplied at replay, never invented zero.
JSON_SOURCE_IP = None
JSON_TARGET_IP = None
JSON_SOURCE_PORT = None                 # Allocate an unused port per replay.
JSON_TARGET_PORT = None
JSON_DOMAIN = None
JSON_CONTROL = None
JSON_LABEL = "TCP_CPN"
JSON_ATTACKER_ISN = None                # None = random per replay; or a uint32.

# Explicit wire witnesses for fields/ranges not assigned numerically by the CPN.
JSON_CLIENT_WINDOW = 5000
JSON_IP_TTL = 64
JSON_IP_ID = 33345
JSON_DATA37_HEX = (b"X" * 37).hex()
JSON_PROJECTED_PAYLOAD_LENGTH = 0        # 0 or 37 for a projected 0/37 class.
JSON_FUTURE_ACK_GAP = 65536
JSON_OLD_ACK_GAP = 1048576
JSON_REPLY_TIMEOUT = 5.0
JSON_TIMER_REPLY_TIMEOUT = 30.0
JSON_QUIET_INTERVAL = 0.05
JSON_TAIL_WAIT = 0.25

# ==================== 6. INSPECTION AND RESOURCE LIMITS ==================
INSPECT_ONLY = False                    # Print names/marking without searching.
MAX_MARKINGS = 600_000                  # Nine ISN choices have distinct markings.
                                        # Resource limits ABORT, never skip work.
MAX_EXPANDED_PREFIXES = 5_000_000        # 0 disables any of these limits.
MAX_QUEUE = 10_000_000
SEARCH_SECONDS = 0.0
# ---------------------------------------------------------------------

from collections import Counter, defaultdict, deque
from contextlib import ExitStack
from dataclasses import dataclass
from functools import lru_cache
from heapq import heappop, heappush
from itertools import product
from time import perf_counter
import ast
import base64
from copy import deepcopy
import csv
import hashlib
import json
import math
import re
import sys
import xml.etree.ElementTree as ET


class Unsupported(ValueError):
    pass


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
                 identity="transitions", isn_domains=()):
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
        if identity not in {"transitions", "bindings", "semantic"}:
            raise ValueError("PATH_IDENTITY must be semantic, transitions or bindings.")
        self.identity = identity
        if (not isinstance(isn_domains, (tuple, list)) or
                any(not isinstance(d, str) or not d for d in isn_domains) or
                len(set(isn_domains)) != len(isn_domains)):
            raise ValueError("ISN_COLOR_DOMAINS must list distinct scalar domain names.")
        if any(d in definitions and d not in self.classes for d in isn_domains):
            raise ValueError("ISN_COLOR_DOMAINS must name scalar classes, not products.")
        self.isn_domains = tuple(d for d in isn_domains if d in self.classes) if identity == "semantic" else ()
        self.isn_domain_index = {d: i for i, d in enumerate(self.isn_domains)}
        self.isn_fixed_colors = set()  # Literal constants are semantic anchors.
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
            for kind in ("INPUT", "OUTPUT"):
                for p, terms in merged[kind]:
                    if self.domains[p]:
                        for _, symbols in terms:
                            self.isn_fixed_colors.update(c for variable, c in symbols if not variable)
            self.isn_fixed_colors.update(self.color_ids[c] for c in re.findall(r"\b\w+\b", guard_text)
                                         if c in self.color_ids)
            used.update(self.var_ids[v] for v in re.findall(r"\b\w+\b", guard_text) if v in self.var_ids)
            free = tuple(sorted(used - bound))
            choices = tuple(tuple(self.color_ids[c] for c in self.classes[variable_domains[self.variables[v]]]) for v in free)
            matches = [p for p in prefixes if name.startswith(p)]
            cost = costs.get(name, prefixes[max(matches, key=len)] if matches else default_cost)
            self.rules.append(Rule(name, merged["INPUT"], merged["OUTPUT"], tuple(rows["INHIBITOR"]),
                                   tuple(sorted(used)), free, choices, self.compile_guard(guard_text), priority, cost))
        self.priorities = sorted({r.priority for r in self.rules}, reverse=True)

    def identity_seed(self, markings):
        """Anchor ISNs already present at the start, in goals or as constants.

        Equality to those colors has semantic meaning in this query. Every
        remaining color gets its alias on first occurrence in a visible word.
        """
        groups = [[] for _ in self.isn_domains]
        for state in markings:
            for p, domain in enumerate(self.domains):
                if domain:
                    for token, _ in self.values[p][state[p]]:
                        for scalar, color in zip(self.dimensions[domain], token):
                            if scalar in self.isn_domain_index:
                                group = groups[self.isn_domain_index[scalar]]
                                if color not in group:
                                    group.append(color)
        for domain, group in zip(self.isn_domains, groups):
            group.extend(self.color_ids[c] for c in self.classes[domain]
                         if self.color_ids[c] in self.isn_fixed_colors and self.color_ids[c] not in group)
        return tuple(tuple(group) for group in groups)

    @lru_cache(None)
    def semantic_label(self, action, history):
        """Rename ISN colors bijectively across the WHOLE visible history.

        All non-ISN binding values remain exact. Keeping this mapping alongside
        a marking distinguishes 'reuse the first ISN' from 'use a new ISN',
        even when those histories later reach the same underlying marking.
        """
        groups = list(history)
        bindings = []
        for variable, color in re.findall(r"(\w+)=<([^>]+)>", action):
            domain = self.variable_domains[variable]
            if domain in self.isn_domain_index:
                index, value = self.isn_domain_index[domain], self.color_ids[color]
                if value not in groups[index]:
                    groups[index] += (value,)
                color = f"{domain}:{groups[index].index(value) + 1}"
            bindings.append(f"{variable}=<{color}>")
        return action.split(" [", 1)[0] + " [" + ", ".join(bindings) + "]", tuple(groups)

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
        if any(not self.domains[p] and state[p] < n for p, n in rule.inputs):
            return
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
                label = (action if self.identity in {"bindings", "semantic"} else rule.name) if rule.cost else None
                yield tuple(reached), action, rule.cost, label

    def successors(self, state):
        """SIMULATION: input matching -> guards/inhibitors -> consume -> produce.

        All highest-enabled immediate-priority bindings are possible. EXP can
        fire only when no immediate transition is enabled. Elapsed time and
        probabilities are not search costs; this is explicitly an UNTIMED view.
        """
        for priority in self.priorities:
            enabled = False
            for rule in self.rules:
                if rule.priority == priority:
                    for firing in self._rule_firings(state, rule):
                        enabled = True
                        yield firing
            if enabled:
                return

    def pretty(self, state):
        result = {}
        for p, name in enumerate(self.names):
            if not self.domains[p]:
                result[name] = str(state[p])
            else:
                terms = [(str(n) if n != 1 else "") + "<" + ",".join(self.color_names[c] for c in token) + ">"
                         for token, n in self.values[p][state[p]]]
                result[name] = " + ".join(terms) or "0"
        return result


class Reachability:
    def __init__(self, model, start, goals, match="contains", empty=(), stable=False,
                 max_markings=100000, max_prefixes=0, max_queue=0, seconds=0,
                 use_goal_distances=False):
        if match not in {"contains", "exact"} or not isinstance(goals, (list, tuple)) or not goals:
            raise ValueError("Use nonempty GOALS and GOAL_MATCH contains/exact.")
        self.model, self.initial = model, 0
        self.states, self.ids = [start], {start: 0}
        self.cache, self.goal_cache, self.closures, self.moves = {}, {}, {}, {}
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
        self.use_goal_distances = use_goal_distances
        self.max_markings, self.max_prefixes, self.max_queue = max_markings, max_prefixes, max_queue
        self.started = self.last_progress = perf_counter()
        self.deadline = self.started + seconds if seconds else None
        self.stats = {"status": "running", "expanded_prefixes": 0, "peak_queue": 1,
                      "lookahead": False, "path_pruning": False, "processes": 1}
        self.histories = [model.identity_seed([start] + [model.read_marking(p) for p in goals])]
        if model.identity == "semantic":
            self.ids = {(start, self.histories[0]): 0}

    def check(self):
        if self.deadline and perf_counter() >= self.deadline:
            raise BudgetReached("time_limit")

    def intern(self, state, history=None):
        key = (state, history) if self.model.identity == "semantic" else state
        if key not in self.ids:
            if self.max_markings and len(self.states) >= self.max_markings:
                raise BudgetReached("marking_limit")
            self.ids[key] = len(self.states)
            self.states.append(state)
            self.histories.append(history)
        return self.ids[key]

    def raw_edges(self, sid):
        self.check()
        if sid not in self.cache:
            edges = []
            for target, action, cost, label in self.model.successors(self.states[sid]):
                history = self.histories[sid]
                if cost and self.model.identity == "semantic":
                    label, history = self.model.semantic_label(action, history)
                edges.append(Edge(self.intern(target, history), action, cost, label))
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


def dijkstra_remaining_costs(graph):
    """Simulate the FULL reachable net, then DIJKSTRA backwards from all goals.

    No enabled transitions/bindings are excluded. Goals end an execution, as
    in the forward search. h[s] is the exact cheapest remaining packet cost.
    A resource limit aborts this phase rather than approximating distances.
    """
    todo, reached, reverse, goals = deque([graph.initial]), {graph.initial}, defaultdict(list), []
    while todo:
        graph.check()
        sid = todo.popleft()
        if graph.is_goal(sid):
            goals.append(sid)
        for edge in graph.edges(sid):
            reverse[edge.target].append((sid, edge.cost))
            if edge.target not in reached:
                reached.add(edge.target)
                todo.append(edge.target)
        if perf_counter() - graph.last_progress >= 10:
            print(f"  Full net: reached={len(reached):,}; pending={len(todo):,}; goals={len(goals):,}", flush=True)
            graph.last_progress = perf_counter()
    distances = [math.inf] * len(graph.states)
    heap = []
    for sid in goals:
        distances[sid] = 0
        heappush(heap, (0, sid))
    while heap:
        graph.check()
        distance, sid = heappop(heap)
        if distance != distances[sid]:
            continue
        for previous, edge_cost in reverse[sid]:
            candidate = distance + edge_cost
            if candidate < distances[previous]:
                distances[previous] = candidate
                heappush(heap, (candidate, previous))
    graph.stats.update(goal_potential="exact reverse Dijkstra", full_net_reached=len(reached),
                       full_net_goals=len(goals), initial_remaining_cost=distances[graph.initial]
                       if math.isfinite(distances[graph.initial]) else None)
    return distances


def dijkstra_k_paths(graph, k):
    """DIJKSTRA enumeration of distinct visible words, with optional potentials.

    A queue item = total cost, complete word, its reachable marking set.
    Under semantic identity, a word includes every non-ISN binding and the
    consistent ISN aliases. Only ISN-renaming alternatives share that word.
    Different words NEVER disappear just because they reach the same marking.
    No packet filters or sampled bindings are used. Optional remaining costs
    h come from a separate exact Dijkstra on the FULL simulated net. For a
    reachable marking set S, h(S)=min(h[s] for s in S). A visible move S->T
    of cost c has nonnegative reweighted cost c+h(T)-h(S). Thus Dijkstra on
    this word graph queues g+h(S), and every completed goal is ranked by its
    ORIGINAL total g (because h=0 there). This is also the exact-potential
    form of A*. Equal-cost goals may be returned in a different tie order.
    Unreachable prefixes stay queued with infinite remaining cost; reaching
    infinity proves that the remaining frontier contains no successful word.
    Zero-cost firings are explored in closure() and remain in exported traces.
    """
    found = expanded = 0
    try:
        distances = dijkstra_remaining_costs(graph) if graph.use_goal_distances else None
        def remaining(subset):
            return min((distances[s] for s in subset), default=math.inf) if distances is not None else 0
        initial = graph.closure({graph.initial})
        heap = [(remaining(initial), 0, (), initial)]
        while heap and found < k:
            graph.check()
            bound, negative_cost, word, subset = heappop(heap)
            if not math.isfinite(bound):
                break                                   # Exact exhaustion proof.
            cost = -negative_cost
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
                total = cost + edge_cost
                priority = total + remaining(target)
                if priority < bound:
                    raise RuntimeError("Inconsistent Dijkstra remaining-cost potential")
                heappush(heap, (priority, -total, word + (label,), target))  # Queue EVERY move.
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


def execution_graph(graph, row):
    """All correlated executions of ONE already ranked word; no new ranking."""
    word = row["sequence"]
    root = (0, graph.initial)
    seen, todo, edges, reverse, goals = {root}, deque([root]), [], defaultdict(list), set()
    while todo:
        position, sid = source = todo.popleft()
        if graph.is_goal(sid):
            if position == len(word):
                goals.add(source)
            continue
        for edge in graph.edges(sid):
            if edge.cost and (position >= len(word) or edge.label != word[position]):
                continue
            target = (position + int(edge.cost > 0), edge.target)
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
    nodes = sorted(live)
    ids = {node: i for i, node in enumerate(nodes)}
    kept = [(a, b, edge) for a, b, edge in edges if a in live and b in live]
    output = {**row, "nodes": [{"state": s, "position": p, "goal": (p, s) in goals} for p, s in nodes],
              "root": ids[root], "edges": [{"from": ids[a], "to": ids[b], "action": e.action,
                  "cost": e.cost, "label": e.label} for a, b, e in kept], "graph_complete": True}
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
                if edge["cost"] == 0 and edge["to"] not in seen:
                    seen.add(edge["to"])
                    todo.append(edge["to"])
        return frozenset(seen)

    first = closure(frozenset({item["root"]}))
    subsets, ids, states = [first], {first: 0}, []
    for subset in subsets:
        targets = defaultdict(set)
        for node in sorted(subset):
            for edge in adjacency[node]:
                if edge["cost"]:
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
              "payload": "", "profiles": ""}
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


def prepare_diagrams(graph, item, style=None):
    """Attach lossless packet alternatives and a compact ALL-variants index."""
    item["variants"] = colored_variants(item)
    packets, ids = [], {}
    for edge in item["edges"]:
        if not edge["cost"]:
            continue
        a, b = item["nodes"][edge["from"]]["state"], item["nodes"][edge["to"]]["state"]
        details = packet_details(graph.model, graph.states[a], graph.states[b], edge["action"], style)
        key = json.dumps(details, sort_keys=True)
        if key not in ids:
            ids[key] = len(packets)
            packets.append(details)
        edge["packet"] = ids[key]
    item["packets"] = packets
    item["path_identity"] = graph.model.identity
    if graph.model.identity == "semantic":
        item["variant_domains"] = list(graph.model.isn_domains)
        item["isn_variables"] = {v: d for v, d in graph.model.variable_domains.items()
                                 if d in graph.model.isn_domain_index}
        # In this TCP adapter, the displayed semantic headers must agree at
        # each packet position. Fail visibly rather than hide a new distinction.
        per_packet = defaultdict(set)
        for edge in item["edges"]:
            if edge["cost"]:
                details = packets[edge["packet"]]
                if details["flags"]:
                    per_packet[item["nodes"][edge["from"]]["position"]].add(tuple(
                        details[k] for k in ("actor", "flags", "seq", "ack_field", "payload")))
        if any(len(values) != 1 for values in per_packet.values()):
            raise Unsupported("This net hides a packet-header distinction outside its send bindings; "
                              "expose that choice on the send transition before grouping ISNs.")
        item["semantic_headers_uniform"] = True
    return item



# ===== JSON presentation only: never enables/fires/prunes CPN transitions =====
JSON_TCP_FLAGS = ("SYN", "ACK", "PSH", "FIN", "RST", "URG", "ECE")
JSON_UINT32 = 2**32

def json_ref(base, offset=0, value=None):
    result = {"base": base}
    if offset:
        result["offset"] = offset
    if value is not None:
        result["value"] = value
    return result


def json_seq_ref(text):
    simple = {"IRS": json_ref("initial"), "ISS": json_ref("server_isn"),
              "ISS+1": json_ref("server_isn", 1), "ISS+2": json_ref("server_isn", 2),
              "RCV.NXT": json_ref("rcv_nxt"),
              "RCV.NXT+RCV.WND": json_ref("window_right"),
              "RCV.NXT < SEQ < RCV.NXT+RCV.WND": json_ref("window_inside"),
              "Old start; 37 bytes overlap RCV.NXT": json_ref("rcv_nxt", -18),
              "Old SEQ/end below RCV.NXT": json_ref("window_old"),
              "SEQ > RCV.NXT+RCV.WND": json_ref("window_future")}
    if text in simple:
        return simple[text]
    if text.startswith("RCV.NXT-"):
        return json_ref("rcv_nxt", -int(text[8:]))
    return json_ack_ref(text)


def json_ack_ref(text):
    table = {"ISS": json_ref("server_isn"), "ISS+1": json_ref("server_isn", 1),
             "ISS+2": json_ref("server_isn", 2),
             "Beyond SND.NXT": json_ref("server_next", JSON_FUTURE_ACK_GAP),
             "Older than bounded ACK history": json_ref("server_isn", -JSON_OLD_ACK_GAP)}
    if text in table:
        return table[text]
    if text in {"0", "2000"}:
        return json_ref("literal", value=int(text))
    raise ValueError("Unsupported symbolic header: " + str(text))


def json_known_value(expression, initial, last_ack):
    """Only substitute provably known values, with modulo-2^32 arithmetic."""
    base = expression["base"]
    value = (expression.get("value", 0) if base == "literal" else
             initial if base == "initial" else last_ack if base == "last_sent_ack" else None)
    return None if value is None else (value + expression.get("offset", 0)) % 2**32


def tcp_reference_record(source, metadata):
    initial = (metadata["wire_defaults"]["initial_seq"] if JSON_ATTACKER_ISN is None
               else JSON_ATTACKER_ISN)
    runtime = {"AttackerISN": {"Mode": "random_uint32"} if initial is None else
               {"Mode": "fixed", "Value": initial},
               "SourcePortPolicy": "allocate_unused_per_replay" if JSON_SOURCE_PORT is None else "configured",
               "ServerISNPolicy": "learn from matched SYN_ACK; preserve the same identity thereafter",
               "SequenceArithmetic": "modulo_2^32", "DataEncoding": "base64",
               "DefaultReplyTimeoutSeconds": JSON_REPLY_TIMEOUT,
               "TailWaitSeconds": JSON_TAIL_WAIT}
    packets = []
    last_ack = None
    for original in source["packets"]:
        incoming = original["sender"] == "server"
        tcp = original["tcp"]
        expr = original["header_expressions"]
        ip = {"SrcIP": JSON_TARGET_IP if incoming else JSON_SOURCE_IP,
              "DstIP": JSON_SOURCE_IP if incoming else JSON_TARGET_IP,
              "ID": None if incoming else original["ip"]["id"],
              "TTL": None if incoming else original["ip"]["ttl"],
              "Options": None if incoming else []}
        ip.update(Version=4, Protocol=6, TOS=None if incoming else original["ip"].get("tos", 0))
        payload = b"" if incoming else bytes.fromhex(tcp["payload_hex"])
        if len(payload) != tcp["payload_length"]:
            raise ValueError("Source payload length mismatch")
        seq = json_known_value(expr["seq"], initial, last_ack)
        ack = json_known_value(expr["ack"], initial, last_ack)
        headers = {"SrcPort": JSON_TARGET_PORT if incoming else JSON_SOURCE_PORT,
                   "DstPort": JSON_SOURCE_PORT if incoming else JSON_TARGET_PORT,
                   "Window": None if incoming else tcp["window"], "Seq": seq, "Ack": ack,
                   "Flags": {f: f in tcp["flags"] for f in JSON_TCP_FLAGS},
                   "Options": None if incoming else [],
                   "Data": base64.b64encode(payload).decode("ascii")}
        if incoming and not tcp["ack_flag_set"]:
            headers["Ack"] = None       # ignored/unconstrained in the source model
        if any(flag not in JSON_TCP_FLAGS for flag in tcp["flags"]):
            raise ValueError("Unsupported flag")
        expressions = {"IP.SrcIP": {"base": "target_ip" if incoming else "source_ip"},
                       "IP.DstIP": {"base": "source_ip" if incoming else "target_ip"},
                       "TCP.SrcPort": {"base": "target_port" if incoming else "source_port"},
                       "TCP.DstPort": {"base": "source_port" if incoming else "target_port"},
                       "TCP.Seq": expr["seq"], "TCP.Ack": expr["ack"]}
        replay = ({"ReceiveAfterStep": original["receive_after_step"],
                   "TimeoutSeconds": original.get("reply_timeout_seconds", JSON_REPLY_TIMEOUT),
                   "LearnServerISN": original["learn_server_isn"],
                   "ObserveAck": expr["ack"]["base"] == "observed",
                   "ObserveWindow": "ACK" in tcp["flags"] and "RST" not in tcp["flags"]}
                  if incoming else {"QuietAfterSeconds": original["quiet_after_seconds"]})
        if incoming:
            replay["MatchFields"] = ["TCP.Flags", "TCP.Data"]
            if not original["learn_server_isn"]:
                replay["MatchFields"].append("TCP.Seq")
            if tcp["ack_flag_set"] and expr["ack"]["base"] != "observed":
                replay["MatchFields"].append("TCP.Ack")
        packet = {"SequenceNum": original["step"], "Incoming": incoming, "IP": ip, "TCP": headers,
                  "Operation": "EXPECT_REPLY" if incoming else "SEND",
                  "Expressions": expressions, "Replay": replay, "PayloadLength": len(payload),
                  "DataEncoding": "base64",
                  "Build": None if incoming else {"ComputeIPv4Checksum": True, "ComputeTCPChecksum": True,
                                                   "FixLengths": True, "CWR": False, "NS": False, "UrgentPointer": 0},
                  "CPN": {"Transition": original["source_transition"],
                          "ColorBindings": original["color_bindings"],
                          "SymbolicHeaders": {"Seq": tcp["seq"], "Ack": tcp["ack"],
                                              "AckFlagSet": tcp["ack_flag_set"],
                                              "PayloadLength": tcp["payload_length_symbolic"]},
                          "ServerStateTrace": original["server_tcp_state_trace"],
                          "BeforeMarking": original["before_marking"],
                          "AfterProcessingMarking": original["after_processing_marking"]}}
        packets.append(packet)
        if not incoming:
            last_ack = ack
    if len(packets) != source.get("packet_count", source["packet_cost"]):
        raise ValueError("Packet count changed")
    return {"Probe": f"CPN[path:{source['path_rank']:06d};variant:{source['variant_ordinal']:06d}]",
            "Domain": JSON_DOMAIN, "Control": JSON_CONTROL, "TargetIP": JSON_TARGET_IP, "TargetPort": JSON_TARGET_PORT,
            "Packets": packets, "Label": JSON_LABEL,
            "Schema": "cendpi-style-probe-definition/v1", "RecordType": "probe_definition",
            "PathRank": source["path_rank"], "ColorVariant": source["variant_ordinal"],
            "ColorVariantsInPath": source["variant_count"], "PacketCost": source["packet_cost"],
            "Runtime": runtime, "ModelSHA256": metadata["model_sha256"],
            "ExpectedGoal": {"State": "TCP_ESTABLISHED", "Source": "CPN", "LiveVerified": False}}


def resolve_json_expression(expression, context):
    base = expression["base"]
    offset = expression.get("offset", 0)
    if base in {"source_ip", "target_ip", "source_port", "target_port"}:
        value = context.get(base)
        if value is None:
            raise ValueError("Required deployment value is unset: " + base)
        if offset:
            raise ValueError("Deployment fields cannot have a sequence offset")
        return value
    def need(name):
        value = context.get(name)
        if value is None:
            raise ValueError("Required runtime value has not been supplied/learned: " + name)
        return value
    if base == "literal":
        value = expression.get("value", 0)
    elif base in {"initial", "server_isn", "server_next", "last_sent_ack"}:
        value = need(base)
    elif base in {"rcv_nxt", "window_right", "window_inside", "window_old", "window_future"}:
        value = need("rcv_nxt")
        if base != "rcv_nxt":
            window = need("window")
            if not 0 <= window <= 65535:
                raise ValueError("This model does not negotiate TCP window scaling")
            if base == "window_right":
                value += window
            elif base == "window_inside":
                if window < 2:
                    raise ValueError("Receive window has no strict interior sequence value")
                value += 1
            elif base == "window_old":
                value -= window + 4096 + 37
            else:
                value += window + 4096
    else:
        raise ValueError("Unknown or receive-only expression base: " + base)
    if not -2**31 < offset < 2**31:
        raise ValueError("Offset outside TCP serial half-space")
    return (value + offset) % JSON_UINT32


def materialize_outgoing_json(packet, context):
    """Return numeric/IP headers and decoded payload for ONE outgoing packet.

    This neither updates TCP context nor serializes/sends network packets.
    Unknown runtime values raise an error; they never silently become zero.
    """
    if packet["Incoming"] or packet["Operation"] != "SEND":
        raise ValueError("Expected server replies must be received, not constructed for sending")
    result = {"IP": deepcopy(packet["IP"]), "TCP": deepcopy(packet["TCP"])}
    for field, expression in packet["Expressions"].items():
        layer, name = field.split(".")
        if expression["base"] in {"source_ip", "target_ip", "source_port", "target_port"}:
            if context.get(expression["base"]) is None and result[layer][name] is not None:
                continue  # a deployment field was already configured in the file
        result[layer][name] = resolve_json_expression(expression, context)
    result["PayloadBytes"] = base64.b64decode(result["TCP"]["Data"], validate=True)
    if len(result["PayloadBytes"]) != packet["PayloadLength"]:
        raise ValueError("Payload bytes do not match the recorded length")
    return result


class BoundExecutions:
    """Iterate ALL correlated bound words and select one connected trace each.

    This is postprocessing of an already ranked result, not a new path search.
    No combinations are constructed from independently selected header fields.
    """
    def __init__(self, item):
        self.item = item
        self.adj = defaultdict(list)
        for i, edge in enumerate(item["edges"]):
            self.adj[edge["from"]].append(i)
        for edges in self.adj.values():
            edges.sort(key=lambda i: (item["edges"][i]["action"], item["edges"][i]["to"], i))

    def words(self):
        states = self.item["variants"]["states"]
        todo = [(self.item["variants"]["root"], ())]
        ordinal = 0
        while todo:
            node, word = todo.pop()
            if states[node]["goal"]:
                ordinal += 1
                yield ordinal, word
            for action, target in reversed(states[node]["next"]):
                todo.append((target, word + (action,)))
        if ordinal != int(self.item["variants"]["count"]):
            raise RuntimeError("JSON variant count disagrees with the complete binding automaton")

    def trace(self, word):
        item = self.item
        parent, todo = {item["root"]: None}, deque([item["root"]])
        while todo:
            node = todo.popleft()
            if item["nodes"][node]["goal"]:
                result = []
                while parent[node] is not None:
                    node, edge_id = parent[node]
                    result.append(edge_id)
                result.reverse()
                if sum(item["edges"][i]["cost"] for i in result) != item["cost"]:
                    raise RuntimeError("JSON trace cost disagrees with its ranked path")
                return result
            for i in self.adj[node]:
                edge = item["edges"][i]
                position = item["nodes"][node]["position"]
                if edge["cost"] and (position >= len(word) or edge["action"] != word[position]):
                    continue
                if edge["to"] not in parent:
                    parent[edge["to"]] = node, i
                    todo.append(edge["to"])
        raise RuntimeError("A colored word has no complete connected execution")


def selected_json_style(model):
    if JSON_STYLE not in {"auto", "tcp", "generic"}:
        raise ValueError("JSON_STYLE must be auto, tcp or generic")
    required = {"A_IRS_ATTACKER", "R_ISS_SERVER", "SEG_FLAGS_NETWORK", "SEG_SEQ_LEN_NETWORK",
                "SEG_ACK_VALUE_NETWORK", "P_LR_NETWORK", "P_SYN_ACK_RL_NETWORK", "TCP_ESTABLISHED"}
    recognized = (required <= set(model.names) and
                  set(model.classes.get("SEQ_LEN", ())) == set(SPAN_TEXT) and
                  set(model.classes.get("ACK_VALUE", ())) == set(ACK_TEXT))
    if JSON_STYLE == "tcp" and not recognized:
        raise Unsupported("TCP JSON needs the supplied TCP model's domains; use JSON_STYLE='generic' for another net")
    mode = "tcp" if JSON_STYLE == "tcp" or JSON_STYLE == "auto" and recognized else "generic"
    if mode == "tcp" and any((r.cost > 0) != r.name.startswith("PACKET_SEND_") for r in model.rules):
        if JSON_STYLE == "auto":
            return "generic"
        raise Unsupported("TCP JSON requires packet sends to have positive costs and processing to cost zero; use generic JSON for other cost schemes")
    return mode


def validate_json_settings(mode):
    if type(JSON_PROGRESS_EVERY) is not int or JSON_PROGRESS_EVERY < 0:
        raise ValueError("JSON_PROGRESS_EVERY must be a nonnegative integer")
    if mode != "tcp":
        return
    for name, value in [("JSON_SOURCE_PORT", JSON_SOURCE_PORT), ("JSON_TARGET_PORT", JSON_TARGET_PORT)]:
        if value is not None and (type(value) is not int or not 1 <= value <= 65535):
            raise ValueError(name + " must be a valid port or None")
    if JSON_CONTROL is not None and type(JSON_CONTROL) is not bool:
        raise ValueError("JSON_CONTROL must be bool or None")
    if JSON_ATTACKER_ISN is not None and (type(JSON_ATTACKER_ISN) is not int or not 0 <= JSON_ATTACKER_ISN < 2**32):
        raise ValueError("JSON_ATTACKER_ISN must be uint32 or None")
    if len(bytes.fromhex(JSON_DATA37_HEX)) != 37 or JSON_PROJECTED_PAYLOAD_LENGTH not in {0, 37}:
        raise ValueError("JSON_DATA37_HEX needs exactly 37 bytes; projected length must be 0 or 37")
    for name, value, maximum, minimum in [("JSON_CLIENT_WINDOW", JSON_CLIENT_WINDOW, 65535, 0),
                                         ("JSON_IP_TTL", JSON_IP_TTL, 255, 1),
                                         ("JSON_IP_ID", JSON_IP_ID, 65535, 0)]:
        if type(value) is not int or not minimum <= value <= maximum:
            raise ValueError(name + " is out of range")
    for value in (JSON_FUTURE_ACK_GAP, JSON_OLD_ACK_GAP):
        if type(value) is not int or not 1 <= value < 2**31:
            raise ValueError("JSON ACK gaps must be inside the TCP serial half-space")
    for value in (JSON_REPLY_TIMEOUT, JSON_TIMER_REPLY_TIMEOUT, JSON_QUIET_INTERVAL, JSON_TAIL_WAIT):
        if not math.isfinite(value) or value < 0:
            raise ValueError("JSON replay timing must be finite and nonnegative")
    if not JSON_REPLY_TIMEOUT or not JSON_TIMER_REPLY_TIMEOUT:
        raise ValueError("JSON response timeouts must be positive")


def json_bindings(action):
    return dict(re.findall(r"(\w+)=<([^>]+)>", action))


def tcp_json_source(item, ordinal, trace, state_labels):
    """Adapt this TCP model's produced header tokens, without changing firings.

    Same finite TCP adapter and explicit wire witnesses as the prior exporter.
    Unsupported response kinds raise an error; generic JSON remains available.
    """
    packets = []
    sends = [j for j, i in enumerate(trace) if item["edges"][i]["cost"]]
    next_send = {start: sends[step+1] if step+1 < len(sends) else len(trace)
                 for step, start in enumerate(sends)}
    pending_receive = previous_send = None
    server_known = False
    for j, i in enumerate(trace):
        edge = item["edges"][i]
        if not edge["cost"]:
            if edge["action"].startswith("A_receive_"):
                if pending_receive is None:
                    raise Unsupported("TCP JSON encountered a receive without a pending reply")
                packets[pending_receive]["receive_after_step"] = len(packets)
                pending_receive = None
            continue
        details = item["packets"][edge["packet"]]
        if details["actor"] not in {0, 1} or not details["flags"]:
            raise Unsupported("A visible firing has no TCP packet metadata; choose generic JSON")
        incoming = details["actor"] == 1
        flags = [] if details["flags"] == "NONE" else details["flags"].split("|")
        length = (JSON_PROJECTED_PAYLOAD_LENGTH if details["payload"] == "0/37 (projected)"
                  else int(details["payload"]))
        if length not in {0, 37}:
            raise Unsupported("Unknown TCP payload profile")
        seq = json_seq_ref(details["seq"])
        ack = json_ref("literal", value=0) if incoming else json_ack_ref(details["ack_field"])
        labels = []
        phase_nodes = [edge["from"]] + [item["edges"][trace[t]]["to"] for t in range(j, next_send[j])]
        for node in phase_nodes:
            value = state_labels[node]
            if not labels or labels[-1] != value:
                labels.append(value)
        packet = {"step": len(packets)+1, "sender": "server" if incoming else "attacker",
                  "source_transition": edge["action"].split(" [", 1)[0],
                  "color_bindings": json_bindings(edge["action"]),
                  "tcp": {"flags": flags, "seq": details["seq"], "ack": details["ack_field"],
                          "ack_flag_set": "ACK" in flags, "payload_length_symbolic": details["payload"],
                          "payload_length": length},
                  "header_expressions": {"seq": seq, "ack": ack},
                  "server_tcp_state_trace": labels,
                  "before_marking": item["nodes"][edge["from"]]["state"],
                  "after_processing_marking": item["nodes"][phase_nodes[-1]]["state"]}
        if incoming:
            if pending_receive is not None:
                raise Unsupported("TCP JSON cannot represent multiple unconsumed replies in this adapter")
            learn = False
            if flags == ["SYN", "ACK"]:
                ack = json_ref("initial", 1)
                learn, server_known = not server_known, True
            elif flags == ["RST"]:
                seq = json_ref("last_sent_ack")
            elif flags == ["ACK"]:
                ack = json_ref("observed")
            else:
                raise Unsupported("TCP JSON adapter v1 cannot encode response " + details["flags"] +
                                  "; use JSON_STYLE='generic' to retain its exact firings/markings")
            packet["header_expressions"] = {"seq": seq, "ack": ack}
            packet["learn_server_isn"] = learn
            packet["reply_timeout_seconds"] = (JSON_TIMER_REPLY_TIMEOUT if any(s in edge["action"] for s in
                                                 ("retransmit", "defer_accept_expires")) else JSON_REPLY_TIMEOUT)
            pending_receive, previous_send = len(packets), None
        else:
            if previous_send is not None:
                packets[previous_send]["quiet_after_seconds"] = JSON_QUIET_INTERVAL
            packet["ip"] = {"ttl": JSON_IP_TTL, "tos": 0, "id": JSON_IP_ID, "protocol": "tcp"}
            packet["tcp"].update(window=JSON_CLIENT_WINDOW,
                                  payload_hex=JSON_DATA37_HEX if length else "")
            packet["quiet_after_seconds"] = 0
            previous_send = len(packets)
        packets.append(packet)
    if pending_receive is not None:
        raise Unsupported("TCP JSON endpoint leaves a reply unconsumed; use generic JSON for that query")
    return {"path_rank": item["rank"], "variant_ordinal": ordinal,
            "variant_count": int(item["variants"]["count"]), "packet_cost": item["cost"],
            "packet_count": len(packets), "packets": packets}


def reference_only_tcp(record):
    """Keep exactly the packet-JSON keys present in the supplied reference."""
    result = {key: record[key] for key in
              ("Probe", "Domain", "Control", "TargetIP", "TargetPort", "Packets", "Label")}
    result["Packets"] = []
    for packet in record["Packets"]:
        clean = {key: packet[key] for key in ("SequenceNum", "Incoming", "IP", "TCP")}
        clean["IP"] = {key: packet["IP"][key] for key in
                       ("SrcIP", "DstIP", "ID", "TTL", "Options")}
        clean["TCP"] = {key: packet["TCP"][key] for key in
                        ("SrcPort", "DstPort", "Window", "Seq", "Ack", "Flags", "Options", "Data")}
        clean["TCP"]["Flags"] = {key: packet["TCP"]["Flags"][key] for key in JSON_TCP_FLAGS}
        result["Packets"].append(clean)
    return result


def json_records(graph, item, mode, metadata):
    """Yield one expanded record at a time, including EVERY colored variant."""
    executions = BoundExecutions(item)
    if mode == "tcp":
        state_places = [(i, n) for i, n in enumerate(graph.model.names) if not graph.model.domains[i] and
                        (n == "TCP_ESTABLISHED" or n.startswith("TCP_") and n.endswith("_SERVER")
                         and n != "TCP_DEFER_ACCEPT_SERVER")]
        state_labels = [[name for i, name in state_places if graph.states[node["state"]][i]]
                        for node in item["nodes"]]
    for ordinal, word in executions.words():
        trace = executions.trace(word)
        final_node = item["edges"][trace[-1]]["to"] if trace else item["root"]
        if mode == "tcp":
            source = tcp_json_source(item, ordinal, trace, state_labels)
            record = tcp_reference_record(source, metadata)
            if item["cost"] != len(word):
                record["PacketCount"] = len(word)
            final_states = state_labels[final_node]
            record["ExpectedGoal"]["State"] = final_states[0] if len(final_states) == 1 else final_states
            if not JSON_INCLUDE_METADATA:
                record = reference_only_tcp(record)
        else:
            record = {"Schema": "pnpro-colored-execution/v1", "RecordType": "cpn_execution_definition",
                      "PathRank": item["rank"], "ColorVariant": ordinal,
                      "ColorVariantsInPath": int(item["variants"]["count"]), "Cost": item["cost"],
                      "VisibleFiringCount": len(word), "VisibleSequence": list(word),
                      "InitialMarking": item["nodes"][item["root"]]["state"],
                      "FinalMarking": item["nodes"][final_node]["state"],
                      "MarkingsFile": "markings.json", "ModelSHA256": metadata["model_sha256"],
                      "Firings": [{"Transition": item["edges"][i]["action"].split(" [", 1)[0],
                                   "ColorBindings": json_bindings(item["edges"][i]["action"]),
                                   "Cost": item["edges"][i]["cost"],
                                   "Visible": bool(item["edges"][i]["cost"]),
                                   "BeforeMarking": item["nodes"][item["edges"][i]["from"]]["state"],
                                   "AfterMarking": item["nodes"][item["edges"][i]["to"]]["state"]}
                                  for i in trace]}
        yield record



def save_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=True, indent=2) + "\n", encoding="utf-8")


def main():
    if sys.version_info < (3, 11):
        raise ValueError("Use Python 3.11 or newer.")
    if type(K) is not int or K < 1:
        raise ValueError("K must be positive.")
    for name, value in [("MAX_MARKINGS", MAX_MARKINGS), ("MAX_EXPANDED_PREFIXES", MAX_EXPANDED_PREFIXES), ("MAX_QUEUE", MAX_QUEUE)]:
        nonnegative_int(value, name)
    if not math.isfinite(SEARCH_SECONDS) or SEARCH_SECONDS < 0:
        raise ValueError("SEARCH_SECONDS must be finite and nonnegative.")
    for name, flag in [("EXPORT_HTML", EXPORT_HTML), ("EXPORT_JSON", EXPORT_JSON), ("JSON_INCLUDE_METADATA", JSON_INCLUDE_METADATA),
                       ("EXPORT_JSON_NO_COLOR_VARIANTS", EXPORT_JSON_NO_COLOR_VARIANTS),
                       ("OVERWRITE", OVERWRITE), ("INSPECT_ONLY", INSPECT_ONLY),
                       ("USE_EXACT_GOAL_DISTANCES", USE_EXACT_GOAL_DISTANCES),
                       ("GOAL_NO_ZERO_COST_ENABLED", GOAL_NO_ZERO_COST_ENABLED)]:
        if type(flag) is not bool:
            raise ValueError(name + " must be Boolean.")
    if DIAGRAM_STYLE not in {"tcp", "generic"} or len(LANE_NAMES) != 2:
        raise ValueError("Choose DIAGRAM_STYLE tcp/generic and two LANE_NAMES.")
    if type(VARIANTS_PER_BATCH) is not int or VARIANTS_PER_BATCH < 1:
        raise ValueError("VARIANTS_PER_BATCH must be positive; it never limits the variants exported.")
    if not LEFT_ACTOR_SUFFIX or not RIGHT_ACTOR_SUFFIX or LEFT_ACTOR_SUFFIX == RIGHT_ACTOR_SUFFIX:
        raise ValueError("Use two different nonempty actor suffixes for drawing.")
    model = Model(MODEL_FILE, PAGE, DEFAULT_COST, TRANSITION_COSTS, PREFIX_COSTS,
                  PATH_IDENTITY, ISN_COLOR_DOMAINS)
    start = model.initial if START_MARKING is None else model.read_marking(START_MARKING)
    if INSPECT_ONLY:
        print(json.dumps({"page": model.page, "places": model.names, "initial": model.pretty(start),
                          "transitions": [{"name": r.name, "cost": r.cost, "priority": r.priority} for r in model.rules]}, indent=2))
        return 0
    json_style = selected_json_style(model) if EXPORT_JSON else None
    if EXPORT_JSON:
        validate_json_settings(json_style)
    out = Path(RESULTS).expanduser().resolve()
    if out == HERE or HERE.is_relative_to(out) or model.path.is_relative_to(out):
        raise ValueError("Choose RESULTS separately from source/model files.")
    if out.exists() and any(out.iterdir()) and not OVERWRITE:
        raise FileExistsError("Results folder is not empty. Change RESULTS or set OVERWRITE=True.")
    graph = Reachability(model, start, GOALS, GOAL_MATCH, GOAL_EMPTY_PLACES, GOAL_NO_ZERO_COST_ENABLED,
                         MAX_MARKINGS, MAX_EXPANDED_PREFIXES, MAX_QUEUE, SEARCH_SECONDS,
                         USE_EXACT_GOAL_DISTANCES)
    out.mkdir(parents=True, exist_ok=True)
    if OVERWRITE:
        for name in ("paths.csv", "paths.jsonl", "search_summary.json", "execution_graphs.jsonl", "markings.json", "index.html",
                     "tcp_probes.jsonl", "colored_paths.jsonl", "tcp_probes.jsonl.partial", "colored_paths.jsonl.partial",
                     "tcp_probes_color_variants.jsonl", "tcp_probes_color_variants.jsonl.partial",
                     "tcp_probes_no_color_variants.jsonl", "colored_paths_no_color_variants.jsonl",
                     "tcp_probes_no_color_variants.jsonl.partial", "colored_paths_no_color_variants.jsonl.partial",
                     "example_probe.json", "example_path.json"):
            path = out / name
            if path.is_file():
                path.unlink()
    rows = []
    with (out / "paths.jsonl").open("w", encoding="utf-8") as stream:
        for row in dijkstra_k_paths(graph, K):
            rows.append(row)
            stream.write(json.dumps(row) + "\n")
            stream.flush()
            if row["rank"] <= 3 or row["rank"] % 100 == 0:
                print(f"Found {row['rank']}/{K}: cost={row['cost']}; visible firings={len(row['sequence'])}", flush=True)
    with (out / "paths.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream)
        writer.writerow(["rank", "cost", "visible_firings", "sequence"])
        writer.writerows((r["rank"], r["cost"], len(r["sequence"]), " -> ".join(r["sequence"])) for r in rows)
    report = {**graph.stats, "requested": K, "requested_k_reached": len(rows) == K,
              "search_exhausted": graph.stats["status"] == "exhausted", "page": model.page,
              "model_file": str(model.path), "model_sha256": hashlib.sha256(model.path.read_bytes()).hexdigest(),
              "source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              "places": len(model.places), "transitions": len(model.rules), "arcs": model.arc_count,
              "markings": len(graph.states), "initial_marking": model.pretty(start),
              "goals": GOALS, "goal_match": GOAL_MATCH, "goal_empty_places": GOAL_EMPTY_PLACES,
              "goal_no_zero_cost_enabled": GOAL_NO_ZERO_COST_ENABLED, "path_identity": PATH_IDENTITY,
              "use_exact_goal_distances": USE_EXACT_GOAL_DISTANCES,
              "enumeration": "Dijkstra with exact goal potentials (A*)" if USE_EXACT_GOAL_DISTANCES
                             else "plain uniform-cost enumeration",
              "variant_domains": list(model.isn_domains),
              "probe_identity_rule": ("exact send transitions and all non-ISN bindings; "
                                      "consistent ISN renaming preserves reuse/equality"
                                      if PATH_IDENTITY == "semantic" else PATH_IDENTITY),
              "concrete_markings": len(set(graph.states)),
              "isn_domain_colors": {d: list(model.classes[d]) for d in model.isn_domains},
              "default_cost": DEFAULT_COST, "cost_overrides": TRANSITION_COSTS, "prefix_costs": PREFIX_COSTS,
              "zero_cost_firings": "internal, hidden from words, retained in traces",
              "native_GreatSPN_used": False, "semantics": "untimed", "python": sys.version,
              "html_complete": False, "json_requested": EXPORT_JSON, "json_style": json_style,
              "json_layout": ("extended" if JSON_INCLUDE_METADATA else "reference") if json_style == "tcp" else json_style,
              "json_complete": False, "json_records": 0,
              "json_no_color_variants_requested": EXPORT_JSON and EXPORT_JSON_NO_COLOR_VARIANTS,
              "json_no_color_variants_complete": False, "json_no_color_variants_records": 0}
    save_json(out / "search_summary.json", report)
    if EXPORT_HTML or EXPORT_JSON:
        print("Exporting all probe/ISN variants and complete execution graphs...", flush=True)
        graph.deadline = None
        used, exports = set(), []
        total_variants, json_count, no_color_count = 0, 0, 0
        json_digest, no_color_digest = hashlib.sha256(), hashlib.sha256()
        json_filename = "tcp_probes_color_variants.jsonl" if json_style == "tcp" else "colored_paths.jsonl"
        json_partial = out / (json_filename + ".partial")
        no_color_filename = ("tcp_probes.jsonl" if json_style == "tcp"
                             else "colored_paths_no_color_variants.jsonl")
        no_color_partial = out / (no_color_filename + ".partial")
        metadata = {"model_sha256": report["model_sha256"],
                    "wire_defaults": {"initial_seq": JSON_ATTACKER_ISN}}
        try:
            with ExitStack() as files:
                stream = files.enter_context((out / "execution_graphs.jsonl").open("w", encoding="utf-8"))
                json_stream = files.enter_context(json_partial.open("wb")) if EXPORT_JSON else None
                no_color_stream = files.enter_context(no_color_partial.open("wb")) if report["json_no_color_variants_requested"] else None
                for row in rows:
                    style = "tcp" if json_style == "tcp" else DIAGRAM_STYLE
                    item = prepare_diagrams(graph, execution_graph(graph, row), style)
                    if EXPORT_HTML:
                        exports.append(item)
                    used.update(n["state"] for n in item["nodes"])
                    stream.write(json.dumps(item, separators=(",", ":")) + "\n")
                    total_variants += int(item["variants"]["count"])
                    if EXPORT_JSON:
                        for variant_index, record in enumerate(json_records(graph, item, json_style, metadata), 1):
                            encoded = (json.dumps(record, separators=(",", ":"), ensure_ascii=True) + "\n").encode()
                            json_stream.write(encoded)
                            json_digest.update(encoded)
                            json_count += 1
                            # One connected, complete variant of THIS probe.
                            # Do not deduplicate packet bodies: null headers can
                            # conceal differences between distinct probe ranks.
                            if no_color_stream is not None and variant_index == 1:
                                no_color_stream.write(encoded)
                                no_color_digest.update(encoded)
                                no_color_count += 1
                            if json_count == 1:
                                save_json(out / ("example_probe.json" if json_style == "tcp" else "example_path.json"), record)
                            if JSON_PROGRESS_EVERY and json_count % JSON_PROGRESS_EVERY == 0:
                                print(f"  JSON: {json_count:,} complete colored variants written", flush=True)
            markings = {str(s): model.pretty(graph.states[s]) for s in sorted(used)}
            save_json(out / "markings.json", markings)
            report["colored_packet_variants"] = str(total_variants)
            if EXPORT_JSON:
                if json_count != total_variants:
                    raise RuntimeError("JSON record count does not equal all successful colored variants")
                if report["json_no_color_variants_requested"] and no_color_count != len(rows):
                    raise RuntimeError("No-color JSON must contain exactly one record per ranked probe")
                json_partial.replace(out / json_filename)
                report.update(json_complete=True, json_records=json_count, json_file=json_filename,
                              json_sha256=json_digest.hexdigest(), json_bytes=(out / json_filename).stat().st_size)
                print("JSON:", out / json_filename, flush=True)
                if report["json_no_color_variants_requested"]:
                    no_color_partial.replace(out / no_color_filename)
                    report.update(json_no_color_variants_complete=True,
                                  json_no_color_variants_records=no_color_count,
                                  json_no_color_variants_file=no_color_filename,
                                  json_no_color_variants_selection="first bound-word variant per ranked probe; original identifier retained",
                                  json_no_color_variants_sha256=no_color_digest.hexdigest(),
                                  json_no_color_variants_bytes=(out / no_color_filename).stat().st_size)
                    print("JSON (one variant per probe):", out / no_color_filename, flush=True)
            if EXPORT_HTML:
                data = {"report": {**report, "html_complete": True}, "paths": exports, "markings": markings,
                        "display": {"lanes": LANE_NAMES, "style": DIAGRAM_STYLE, "batch": VARIANTS_PER_BATCH}}
                payload = json.dumps(data, separators=(",", ":")).replace("<", "\\u003c")
                browser = BROWSER
                if PATH_IDENTITY == "semantic":
                    for old, new in (("All colored variants", "All ISN variants"),
                                     ("all colored variants", "all ISN variants"),
                                     ("Colored variant", "ISN variant"),
                                     ("colored packet variants", "ISN variants"),
                                     ("successful colored variants", "successful ISN variants"),
                                     ("all symbolic packet variants", "semantic probes; ISN-only variants")):
                        browser = browser.replace(old, new)
                (out / "index.html").write_text(browser.replace("__DATA__", payload), encoding="utf-8")
                report["html_complete"] = True
                print("Open:", out / "index.html", flush=True)
        except BaseException as error:
            report.update(export_error=f"{type(error).__name__}: {error}", total_seconds=perf_counter()-graph.started)
            save_json(out / "search_summary.json", report)
            raise
    report["total_seconds"] = perf_counter() - graph.started
    save_json(out / "search_summary.json", report)
    print(f"Status={report['status']}; found={len(rows)}; results={out}", flush=True)
    return 0 if report["requested_k_reached"] or report["search_exhausted"] else 2


BROWSER = r'''<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark">
<title>TCP CPN · All colored variants</title>
<style>
:root{--bg:#09121f;--panel:#111f31;--line:#294158;--fg:#e4edf8;--muted:#9db3cb;--left:#61dbce;--right:#ffbe7a}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.6 system-ui,sans-serif}
header{padding:18px 25px;border-bottom:1px solid var(--line);display:flex;gap:18px;align-items:center}
h1{font-size:23px;margin:0}h2{font-size:24px;margin:0 0 8px}h3{font-size:17px;margin:0 0 10px}h4{margin:18px 0 8px}
button,input,select{font:inherit;color:var(--fg);background:#192c42;border:1px solid var(--line);border-radius:8px;padding:8px 12px}
button,a,summary{cursor:pointer}button:hover{border-color:var(--left)}button:disabled{opacity:.55;cursor:default}a{color:var(--left)}
.layout{display:grid;grid-template-columns:285px minmax(0,1fr)}aside{padding:18px;border-right:1px solid var(--line);position:sticky;top:0;height:100vh}
.search{display:grid;gap:10px}.search input{width:100%;min-width:0}#list{height:calc(100vh - 180px);overflow:auto;margin-top:12px}
#list a{display:block;text-decoration:none;color:var(--fg);padding:12px;border:1px solid var(--line);border-radius:10px;margin-bottom:9px;overflow-wrap:anywhere}
#list a.active{border-color:var(--left);background:#163238}#list small{display:block;margin-top:4px}main{padding:25px;min-width:0;max-width:1500px}
.muted,small{color:var(--muted)}.card{background:var(--panel);border:1px solid var(--line);border-radius:13px;padding:20px;margin:16px 0;overflow:auto}
.stats,.toolbar,.tabs{display:flex;gap:9px;flex-wrap:wrap;align-items:center}.stats span{padding:7px 12px;background:#192d43;border-radius:7px}
.representative{border-color:#6d5c98}.vary-key{display:inline-block;padding:3px 9px;border-radius:5px;background:#302444;color:#d1b2ff;border:1px solid #80649f;font-weight:600}.state-note{color:#b5d5d0}
.variant{content-visibility:auto;contain-intrinsic-size:auto 1000px}.variant-head{display:flex;justify-content:space-between;gap:12px;align-items:center;flex-wrap:wrap}
.variant h3{margin:0}.variant svg{width:100%;min-width:610px;display:block}.variant-tools{display:flex;gap:8px;margin-top:12px;flex-wrap:wrap}
svg text{font-family:ui-monospace,SFMono-Regular,Consolas,monospace}svg .packet{cursor:pointer}svg .packet:hover .packet-box{stroke:#d2ece9}
svg .packet:focus{outline:none}svg .packet:focus .packet-box{stroke:#fff;stroke-width:2}
code,pre,.mono{font-family:ui-monospace,SFMono-Regular,Consolas,monospace}.mono,pre{white-space:pre-wrap;overflow-wrap:anywhere}
table{width:100%;border-collapse:collapse;font-size:13px}td,th{padding:9px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top;overflow-wrap:anywhere}th{color:var(--muted)}
.notice{border-left:3px solid var(--right);padding-left:13px}.hint{max-width:850px}.tabs{margin:16px 0}.tabs .on{color:var(--left);border-color:var(--left)}
dialog{width:min(1120px,95vw);max-height:90vh;overflow:auto;background:var(--bg);color:var(--fg);border:1px solid #52758c;border-radius:14px;padding:24px}
dialog::backdrop{background:#02070dcc}.dialog-head{display:flex;justify-content:space-between;align-items:center;gap:15px;position:sticky;top:-24px;background:var(--bg);padding:12px 0;z-index:2}
.dialog-head h2{font-size:20px;margin:0}.state-buttons{display:flex;gap:7px;flex-wrap:wrap}.state-buttons button{padding:5px 9px}.mark-controls{display:flex;gap:16px;align-items:center;flex-wrap:wrap;margin-bottom:15px}
#more{margin:15px 0;width:100%}.binding{font-size:12px}.pill{border:1px solid #39576c;border-radius:20px;padding:3px 10px;color:var(--muted)}
@media(max-width:850px){.layout{grid-template-columns:1fr}aside{position:static;height:auto;border-right:0;border-bottom:1px solid var(--line)}#list{height:210px}main{padding:15px}dialog{padding:15px}.dialog-head{top:-15px}}
</style></head><body>
<header><button id="back">← Back</button><div><h1>CPN paths · All colored variants</h1><div id="subtitle" class="muted"></div></div></header>
<div class="layout"><aside><div class="search"><input id="query" aria-label="Search paths" placeholder="Search rank or transition"><select id="cost" aria-label="Filter cost"><option value="">All costs</option></select></div><p id="count" class="muted"></p><nav id="list"></nav></aside>
<main><div id="status"></div><div id="content"></div><details class="card"><summary>Run details and reproducibility files</summary><pre id="report"></pre><p><a href="paths.csv">Ranked CSV</a> · <a href="paths.jsonl">Ranked JSONL</a> · <a href="execution_graphs.jsonl">Complete execution graphs and all-variant indexes</a> · <a href="markings.json">Markings</a></p></details></main></div>
<dialog id="inspector"><div class="dialog-head"><h2 id="inspect-title"></h2><button id="close-inspector" aria-label="Close details">Close ✕</button></div><div class="tabs" id="inspect-tabs"></div><div id="inspect-body"></div></dialog>
<script type="application/json" id="data">__DATA__</script>
<script>
'use strict';
const D=JSON.parse(document.getElementById('data').textContent),$=s=>document.querySelector(s);
const esc=x=>String(x).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const number=x=>BigInt(x).toLocaleString(),names=D.display.lanes;
let active=null,iterator=null,shown=[],observer=null,inspect=null,representative=null;
$('#subtitle').textContent=`${D.report.page} · ${D.paths.length} ranked paths · all symbolic packet variants`;
$('#report').textContent=JSON.stringify(D.report,null,2);
$('#status').innerHTML=D.report.requested_k_reached?'':`<p class="notice">${esc(D.report.status)}: ${D.paths.length}/${D.report.requested} requested results. ${D.report.search_exhausted?'The search frontier was exhausted.':'This is a partial search.'}</p>`;
for(const c of [...new Set(D.paths.map(p=>p.cost))].sort((a,b)=>a-b)){const o=document.createElement('option');o.value=c;o.textContent=`Cost ${c}`;$('#cost').append(o);}
function rank(){return Number(new URLSearchParams(location.hash.slice(1)).get('r'))||1;}
function flagTitle(d){return d.flags==='NONE'?'No control flags':d.flags.split('|').join(', ');}
function isnSummary(p,word){
  const values=new Map();for(const action of word)for(const m of action.matchAll(/(\w+)=<([^>]+)>/g)){
    if(p.isn_variables?.[m[1]]){if(!values.has(m[1]))values.set(m[1],new Set());values.get(m[1]).add(m[2]);}}
  return [...values].map(([v,colors])=>`${v==='IRS'?names[0]+' ISN (IRS)':v==='ISS'?names[1]+' ISN (ISS)':v+' ISN'}: ${[...colors].join(' → ')}`).join(' · ');
}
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
function headerFields(d){
  const set=new Set(d.flags==='NONE'?[]:d.flags.split('|'));
  const flags=['SYN','ACK','FIN','RST'].filter(f=>set.has(f)).join(', ')||'none';
  const ack=d.ack_field===null||d.ack_field===undefined?'not specified':humanValue(d.ack_field);
  const payload=d.payload==='0/37 (projected)'?'0 or 37 bytes (unspecified)':`${d.payload} bytes`;
  return [['Flags',flags],['Sequence number',humanValue(d.seq)],
          ['Acknowledgment number',ack+(set.has('ACK')?'':' (ignored; ACK flag not set)')],
          ['Payload length',payload]];
}
function packetSummary(p){if(!p._humanSummary){
  const steps=p.sequence.map(()=>new Set());for(const e of p.edges){if(e.cost){const d=p.packets[e.packet];
    if(d?.flags){let text=`${d.actor===null?'':names[d.actor]+': '}${flagTitle(d)}`;
      if(D.report.path_identity==='semantic')text+=` [SEQ=${d.seq}; ACK=${d.ack_field??d.ack}; data=${d.payload}]`;
      steps[p.nodes[e.from].position].add(text);}}}
  p._humanSummary=steps.map((s,i)=>s.size?[...s].join(' / '):p.sequence[i].split(' [')[0]).join(' → ');
}return p._humanSummary;}
function list(){const q=$('#query').value.toLowerCase(),c=$('#cost').value;
const rows=D.paths.filter(p=>(c===''||String(p.cost)===c)&&(`${p.rank} ${packetSummary(p)} ${p.sequence.join(' ')}`.toLowerCase().includes(q)));
$('#count').textContent=`${rows.length} paths shown`;
$('#list').innerHTML=rows.map(p=>`<a href="#r=${p.rank}" class="${p.rank===rank()?'active':''}"><b>Path ${p.rank}</b> · cost ${p.cost}<small>${number(p.variants.count)} colored packet variants</small><small>${esc(packetSummary(p))}</small></a>`).join('');}

// Enumerate ALL accepted bound words from the exported exact automaton.
// Rendering batches change only DOM work; no variant is sampled or discarded.
function* variants(v){const stack=[{node:v.root,word:[]}];while(stack.length){const here=stack.pop(),s=v.states[here.node];
if(s.goal)yield here.word;for(let i=s.next.length-1;i>=0;i--){const [action,target]=s.next[i];stack.push({node:target,word:[...here.word,action]});}}}

function adjacency(p){if(!p._adj){p._adj=p.nodes.map(()=>[]);p.edges.forEach((e,i)=>p._adj[e.from].push(i));}return p._adj;}
function compatible(p,word){
  // Retain connected WHOLE executions matching this entire bound packet word.
  const adj=adjacency(p),seen=new Set([p.root]),todo=[p.root],edges=[],reverse=new Map(),goals=[];
  while(todo.length){const n=todo.pop();if(p.nodes[n].goal){if(p.nodes[n].position===word.length)goals.push(n);continue;}
    for(const i of adj[n]){const e=p.edges[i];if(e.cost&&e.action!==word[p.nodes[n].position])continue;
      edges.push(i);if(!reverse.has(e.to))reverse.set(e.to,[]);reverse.get(e.to).push(e.from);
      if(!seen.has(e.to)){seen.add(e.to);todo.push(e.to);}}}
  const live=new Set(goals),back=[...goals];while(back.length){for(const from of reverse.get(back.pop())||[]){if(!live.has(from)){live.add(from);back.push(from);}}}
  return {nodes:[...live].sort((a,b)=>a-b),edges:edges.filter(i=>live.has(p.edges[i].from)&&live.has(p.edges[i].to)),goals};
}
function wrap(s,width=76){const out=[];let t=String(s);while(t.length>width){let k=t.lastIndexOf(' ',width);if(k<width/2)k=width;out.push(t.slice(0,k));t=t.slice(k).trimStart();}out.push(t);return out;}
function textLines(lines,x,y,color='#e4edf8',size=14){return lines.map((line,i)=>`<text x="${x}" y="${y+i*20}" fill="${color}" font-size="${size}">${esc(line)}</text>`).join('');}
function descriptions(p,g,step){return [...new Set(g.edges.filter(i=>p.edges[i].cost&&p.nodes[p.edges[i].from].position===step).map(i=>p.edges[i].packet))].map(i=>p.packets[i]);}
function fieldVariations(p){
  if(!p._fieldValues){p._fieldValues=p.sequence.map(()=>new Map());
    for(const e of p.edges){if(!e.cost)continue;const d=p.packets[e.packet];if(!d?.flags)continue;
      const fields=p._fieldValues[p.nodes[e.from].position];
      for(const [field,value] of headerFields(d)){if(!fields.has(field))fields.set(field,new Set());fields.get(field).add(value);}}
  }return p._fieldValues;
}
const TCP_STATE_NAMES=['TCP_LISTEN','TCP_NEW_SYN_RECV','TCP_SYN_RECV','TCP_SYN_SENT','TCP_ESTABLISHED','TCP_FIN_WAIT1','TCP_FIN_WAIT2','TCP_CLOSE_WAIT','TCP_CLOSING','TCP_LAST_ACK','TCP_TIME_WAIT','TCP_CLOSE'];
const stateCache=new Map();
function serverState(p,node){if(D.display.style!=='tcp')return '';const id=p.nodes[node].state;if(!stateCache.has(id)){
  const mark=D.markings[String(id)]||{},states=TCP_STATE_NAMES.filter(name=>(mark[name==='TCP_ESTABLISHED'?name:name+'_SERVER']||'0')!=='0');
  stateCache.set(id,states.length===1?states[0]:states.length?'['+states.join(' + ')+']':'');
}return stateCache.get(id);}
function packetPhase(p,g,step){
  if(!g._phaseAdj){g._phaseAdj=p.nodes.map(()=>[]);for(const i of g.edges)g._phaseAdj[p.edges[i].from].push(i);g._phases=new Map();}
  if(g._phases.has(step))return g._phases.get(step);
  const sends=g.edges.filter(i=>p.edges[i].cost&&p.nodes[p.edges[i].from].position===step),pairs=new Map(),changes=new Map();
  function change(i){const e=p.edges[i],a=serverState(p,e.from),b=serverState(p,e.to);
    if(a&&b&&a!==b)changes.set(i,{from:e.from,to:e.to,edge:i,before:a,after:b});}
  for(const i of sends){const e=p.edges[i],before=serverState(p,e.from),todo=[e.to],seen=new Set(todo);change(i);
    while(todo.length){const n=todo.pop(),out=g._phaseAdj[n];
      if(p.nodes[n].goal||out.some(j=>p.edges[j].cost)){
        const after=serverState(p,n);if(before&&after){const key=JSON.stringify([before,after]);
          if(!pairs.has(key))pairs.set(key,{before,after,from:e.from,to:n});}}
      for(const j of out){const next=p.edges[j];if(next.cost)continue;change(j);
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
      const next=g._phaseAdj[n].find(i=>!p.edges[i].cost);if(next===undefined)break;n=p.edges[next].to;}
    if(chain.length===1)chain.push(chain[0]);return ['Server: '+chain.join(' → ')];
  }
  return phase.pairs.map(pair=>'Server'+(phase.pairs.length>1?' (possible)':'')+': '+pair.before+' → '+pair.after);
}
function chooseRepresentative(p){
  // BFS selects ONE complete, correlated execution with the fewest total
  // firings. It is display only: all packet words and variants stay intact.
  const adj=adjacency(p),parent=new Map([[p.root,null]]),todo=[p.root];let goal=null;
  for(let head=0;head<todo.length;head++){const n=todo[head];if(p.nodes[n].goal){goal=n;break;}
    const edges=[...adj[n]].sort((i,j)=>{const a=p.edges[i],b=p.edges[j];
      return a.action<b.action?-1:a.action>b.action?1:a.to-b.to||i-j;});
    for(const i of edges){const e=p.edges[i];if(!parent.has(e.to)){parent.set(e.to,{from:n,edge:i});todo.push(e.to);}}
  }
  if(goal===null)throw Error('No successful representative execution.');
  const edges=[];for(let n=goal;parent.get(n)!==null;){const link=parent.get(n);edges.push(link.edge);n=link.from;}edges.reverse();
  const word=edges.filter(i=>p.edges[i].cost).map(i=>p.edges[i].action);
  if(edges.reduce((s,i)=>s+p.edges[i].cost,0)!==p.cost)throw Error('Representative cost mismatch.');
  let node=p.variants.root,ordinal=1n;
  for(const action of word){let found=false;for(const [candidate,target] of p.variants.states[node].next){
      if(candidate===action){node=target;found=true;break;}ordinal+=BigInt(p.variants.states[target].count);}
    if(!found)throw Error('Representative is missing from complete colored variants.');}
  if(!p.variants.states[node].goal)throw Error('Representative word is incomplete.');
  return {word,ordinal:String(ordinal),graph:{nodes:[p.root,...edges.map(i=>p.edges[i].to)],edges,goals:[goal]}};
}
function diagram(p,word,g,index){
  let y=85,parts=[];const uid=`r${p.rank}v${index}`,left='#61dbce',right='#ffbe7a';
  for(let step=0;step<word.length;step++){
    const ds=descriptions(p,g,step),actor=ds[0]?.actor,color=actor===1?right:left;
    const varying=fieldVariations(p)[step],details=[];for(const [i,d] of ds.entries()){if(d.flags){
      if(ds.length>1)details.push({text:`Header alternative ${i+1}`});
      for(const [field,value] of headerFields(d))for(const text of wrap(`${field}: ${value}`)){
        details.push({text,field,changed:(varying.get(field)?.size||0)>1});}}}
    const [name,binding='']=word[step].split(' [');
    const actionLines=[...wrap(name),...wrap(binding?'['+binding: '[no color variables]')];
    const body=details.length?details:actionLines.map(text=>({text}));
    const states=serverLines(p,g,step,index<0),phase=packetPhase(p,g,step);
    if(states.length){body.push({text:''});for(const line of states)for(const text of wrap(line))body.push({text,state:true,stateChanged:phase.changes.length>0});}
    const height=54+body.length*20;
    const x1=actor===1?875:125,x2=actor===1?125:875;
    parts.push(`<g class="packet" tabindex="0" role="button" aria-label="Inspect packet ${step+1}" data-variant="${index}" data-step="${step}"><title>Click for packet details and server processing</title><rect class="packet-box" x="155" y="${y+45}" width="690" height="${height}" rx="10" fill="#14283b" stroke="#35566e"/><text x="56" y="${y+27}" fill="#9db3cb" font-size="13">${step+1}</text><text x="500" y="${y+9}" text-anchor="middle" fill="${color}" font-size="17" font-weight="600">${esc(ds[0]?.flags?flagTitle(ds[0]):'Visible transition')}${ds.length>1?' · header alternatives':''}</text>`);
    if(actor===null||actor===undefined){parts.push(`<line x1="125" y1="${y+27}" x2="875" y2="${y+27}" stroke="${color}" stroke-dasharray="5 5"/>`);}
    else parts.push(`<line x1="${x1}" y1="${y+27}" x2="${x2}" y2="${y+27}" stroke="${color}" stroke-width="2.5" marker-end="url(#${uid}-${actor})"/>`);
    parts.push(body.map((row,i)=>{const baseline=y+70+i*20;
      return `<g${row.changed?` class="vary-field" data-changing-field="${esc(row.field)}"`:''}>${row.changed?`<title>This header field varies across successful colored variants.</title><rect x="168" y="${baseline-15}" width="660" height="20" rx="3" fill="#302444"/>`:''}<text x="174" y="${baseline}" fill="${row.changed?'#d1b2ff':row.state?(row.stateChanged?'#9bdfbd':'#9db3cb'):'#e4edf8'}" font-size="14"${row.changed?' font-weight="600"':''}>${esc(row.text)}</text></g>`;
    }).join(''),`<text x="174" y="${y+height+31}" fill="#9db3cb" font-size="11">Click for details</text></g>`);
    y+=height+90;
  }
  const finalY=y+8,endStates=[...new Set(g.goals.map(n=>serverState(p,n)).filter(Boolean))];
  const endpoint=endStates.length?'Server: '+endStates.join(' / ')+' · target reached':'Target reached';
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1000 ${finalY+55}" role="img" aria-label="${index<0?'Representative packet sequence':'All packets of colored variant '+(index+1)}"><defs><marker id="${uid}-0" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto"><path d="M0 0L8 4L0 8Z" fill="${left}"/></marker><marker id="${uid}-1" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto"><path d="M0 0L8 4L0 8Z" fill="${right}"/></marker></defs><text x="120" y="32" text-anchor="middle" fill="${left}" font-size="19">${esc(names[0])}</text><text x="880" y="32" text-anchor="middle" fill="${right}" font-size="19">${esc(names[1])}</text><line x1="120" y1="50" x2="120" y2="${finalY}" stroke="#36536c" stroke-dasharray="5 6"/><line x1="880" y1="50" x2="880" y2="${finalY}" stroke="#36536c" stroke-dasharray="5 6"/>${parts.join('')}<text x="500" y="${finalY+24}" text-anchor="middle" fill="#9bdfbd" font-size="14">${esc(endpoint)}</text></svg>`;
}
function appendBatch(){if(!active||!iterator)return;let html='';for(let n=0;n<D.display.batch;n++){
  const next=iterator.next();if(next.done){iterator=null;break;}const word=next.value,index=shown.length;shown.push(word);
  const g=compatible(active,word);if(!g.goals.length)throw Error('Export contains a variant without a successful whole execution.');
  html+=`<section class="card variant" id="variant-${index+1}"><div class="variant-head"><h3>Colored variant ${number(index+1)}</h3><span class="pill">${word.length} sends · cost ${active.cost}</span></div><p class="mono isn-colors">${esc(isnSummary(active,word))}</p>${diagram(active,word,g,index)}<div class="variant-tools"><button data-variant="${index}" data-step="-1" data-tab="markings">Initial marking</button><button data-variant="${index}" data-step="${word.length}" data-tab="markings">Endpoint markings</button><button data-variant="${index}" data-step="-1" data-tab="internal">Internal firing alternatives</button></div></section>`;
  }
  $('#variants').insertAdjacentHTML('beforeend',html);
  const done=BigInt(shown.length)===BigInt(active.variants.count);if(done)iterator=null;
  $('#variant-count').textContent=`${number(shown.length)} of ${number(active.variants.count)} variants rendered on this page${done?' · all shown':''}`;
  $('#more').disabled=!iterator;$('#more').textContent=iterator?`Show next ${D.display.batch} variants`:'All colored variants shown';
}
function representativeCard(p){
  const changing=fieldVariations(p).some(fields=>[...fields.values()].some(values=>values.size>1));
  return `<section class="card representative" id="representative"><div class="variant-head"><h3>Representative packet sequence</h3><span class="pill">Colored variant ${number(representative.ordinal)} of ${number(p.variants.count)}</span></div><p class="hint muted">One complete successful exchange. The full list, including this variant, follows below.</p><p>${changing?'<span class="vary-key">Highlighted header fields change across colored variants</span>':'No displayed header field changes across the successful colored variants.'}</p><p class="hint muted">Server annotations include packet processing up to the next transmission. The representative follows one actual execution; other diagrams list possible before/after outcomes when processing can branch.</p><p class="mono isn-colors">${esc(isnSummary(p,representative.word))}</p>${diagram(p,representative.word,representative.graph,-1)}<div class="variant-tools"><button data-variant="-1" data-step="-1" data-tab="markings">Initial marking</button><button data-variant="-1" data-step="${representative.word.length}" data-tab="markings">Endpoint marking</button><button data-variant="-1" data-step="-1" data-tab="internal">Processing trace</button></div><details><summary>How this representative is selected</summary><p>Breadth-first search selects a complete successful execution with the fewest total CPN firings, including internal processing. Ties use transition/binding text, then target node order. Its packet fields belong to one connected execution. This display selection does not change Dijkstra ranking, costs, or the full set of colored variants.</p></details></section>`;
}
function render(){if(observer)observer.disconnect();list();active=D.paths.find(p=>p.rank===rank())||D.paths[0];shown=[];iterator=null;representative=null;
  if(!active){$('#content').innerHTML='<section class="card">No goal paths were found. Inspect the run details.</section>';return;}
  representative=chooseRepresentative(active);
  $('#content').innerHTML=`<h2>${D.report.path_identity==='semantic'?'Probe':'Path'} ${active.rank}</h2><div class="stats"><span>Cost <b>${active.cost}</b></span><span>${active.sequence.length} visible firings</span><span><b>${number(active.variants.count)}</b> colored packet variants</span></div>${D.report.path_identity==='semantic'?'<p class="notice">SEQ/window class, ACK class, flags and payload profile define separate probes. Only consistent attacker/server ISN color renamings remain variants; ISN reuse stays significant. The supplied model selects one ISN per side at initialization; all reachable combinations appear below.</p>':''}${representativeCard(active)}<section class="card"><h3>All colored variants</h3><p class="hint muted">Every distinct bound packet-send sequence for this result appears below. Arrows show TCP header fields, payload length and the server TCP state before/after processing. Click any packet for details, markings or intermediate state changes. Highlighting compares all successful variants, including those not yet drawn.</p><p class="hint muted">Diagrams load as you scroll to keep memory use down; there is no variant cutoff. Internal zero-cost histories, including cycles, remain available in the inspector.</p><details><summary>How to read the TCP headers</summary><p class="hint">Sequence and acknowledgment values are symbolic. IRS is the attacker's initial sequence number; ISS is the server's. RCV.NXT is the next byte the server expects, RCV.WND its receive window, and SND.NXT its next send sequence number. An ACK field is ignored when the ACK flag is zero.</p><p class="hint muted">Only the modeled SYN, ACK, FIN and RST bits are listed. Numeric ports, advertised-window values, checksums and options are not assigned by this model and are omitted. Where a symbolic case represents several payload lengths, the alternatives are shown explicitly.</p></details><details><summary>Exact CPN firing sequence (advanced)</summary><pre>${esc(active.sequence.join('\n'))}</pre></details><p id="variant-count" class="muted"></p></section><div id="variants"></div><button id="more"></button>`;
  iterator=variants(active.variants);appendBatch();$('#more').onclick=appendBatch;
  if('IntersectionObserver' in window){observer=new IntersectionObserver(entries=>{if(entries.some(e=>e.isIntersecting))appendBatch();},{rootMargin:'400px'});observer.observe($('#more'));}
}

function stateButton(s,label){return `<button data-state="${s}">${esc(label||'M'+s)}</button>`;}
function inspectPacket(index,step,tab='packet'){
  const word=index<0?representative.word:shown[index],g=index<0?representative.graph:compatible(active,word),nodes=g.nodes;
  const packetEdges=g.edges.filter(i=>active.edges[i].cost&&active.nodes[active.edges[i].from].position===step);
  let selected=step<0?active.nodes[active.root].state:step>=word.length?active.nodes[g.goals[0]].state:active.nodes[active.edges[packetEdges[0]].from].state;
  inspect={p:active,word,g,index,step,packetEdges,tab,selected,zeros:false};
  $('#inspect-title').textContent=`Path ${active.rank} · ${index<0?'representative':'variant '+number(index+1)} · ${step<0?'initial state':step>=word.length?'endpoint':`packet ${step+1}`}`;
  renderInspector();if(!$('#inspector').open)$('#inspector').showModal();
}
function serverProcessing(x){
  const lines=serverLines(x.p,x.g,x.step,x.index<0);if(!lines.length)return '';
  const phase=packetPhase(x.p,x.g,x.step);
  return `<section class="card state-note"><h4>Server TCP state processing</h4>${lines.map(line=>`<p class="mono">${esc(line)}</p>`).join('')}<p class="muted">From just before this send through processing before the next packet send, or the endpoint. Unchanged states are shown explicitly.</p>${phase.changes.length?`<details><summary>Intermediate server state changes</summary><p class="muted">Each row is an actual model firing. Rows from alternative branches are not one combined execution.</p><table><thead><tr><th>Before</th><th>After</th></tr></thead><tbody>${phase.changes.map(change=>`<tr><td>${esc(change.before)} ${stateButton(x.p.nodes[change.from].state)}</td><td>${esc(change.after)} ${stateButton(x.p.nodes[change.to].state)}</td></tr>`).join('')}</tbody></table></details>`:'<p class="muted">No TCP state change during this processing interval.</p>'}</section>`;
}
function renderInspector(){const x=inspect,p=x.p;
  $('#inspect-tabs').innerHTML=[['packet','Packet details'],['markings','Markings'],['internal','Internal firings']].map(([key,title])=>`<button data-inspect-tab="${key}" class="${x.tab===key?'on':''}">${title}</button>`).join('');
  if(x.tab==='packet'){
    const ds=descriptions(p,x.g,x.step);
    $('#inspect-body').innerHTML=(x.step>=0&&x.step<x.word.length?`<h3>Packet headers</h3>${ds.map(d=>`<section class="card"><b>${esc(d.actor===null?'Visible transition':names[d.actor]+' → '+names[1-d.actor])}</b>${d.flags?`<table><tbody>${headerFields(d).map(([field,value])=>`<tr><th>${esc(field)}</th><td>${esc(value)}</td></tr>`).join('')}</tbody></table>`:''}</section>`).join('')}${serverProcessing(x)}<details><summary>CPN mapping (advanced)</summary><pre>${esc(x.word[x.step])}</pre>${ds.map(d=>`<p class="mono muted">${esc(d.profiles)}</p>`).join('')}</details><h4>Before and after sending this packet</h4><p class="muted">Each row is an actual connected firing. Click a state to inspect its complete marking.</p><table><thead><tr><th>Before</th><th>After</th><th>Cost</th></tr></thead><tbody>${x.packetEdges.map(i=>{const e=p.edges[i];return `<tr><td>${stateButton(p.nodes[e.from].state)}</td><td>${stateButton(p.nodes[e.to].state)}</td><td>${e.cost}</td></tr>`;}).join('')}</tbody></table>`:'<p>Select a packet arrow to inspect its exact fields. Initial and endpoint token details are in the Markings tab.</p>');
  }else if(x.tab==='markings'){
    const states=[...new Set(x.g.nodes.map(i=>p.nodes[i].state))].sort((a,b)=>a-b),m=D.markings[String(x.selected)];
    const options=states.map(s=>`<option value="${s}" ${s===x.selected?'selected':''}>M${s}${x.g.goals.some(n=>p.nodes[n].state===s)?' · goal':''}</option>`).join('');
    $('#inspect-body').innerHTML=`<p class="muted">This is one exact whole marking, never a mixture of tokens from different variants. ${x.index<0?'The selector follows the selected representative execution.':'The selector includes all markings on successful executions of this bound packet sequence.'}</p><div class="mark-controls"><label>Marking <select id="state-select">${options}</select></label><label><input type="checkbox" id="zeros" ${x.zeros?'checked':''}> Include empty places</label></div><h3>Exact ${x.zeros?'':'nonzero '}marking M${x.selected}</h3><table><thead><tr><th>Place</th><th>Tokens</th></tr></thead><tbody>${Object.entries(m).filter(([k,v])=>x.zeros||v!=='0').map(([k,v])=>`<tr><td>${esc(k)}</td><td class="mono">${esc(v)}</td></tr>`).join('')}</tbody></table>`;
  }else{
    const edges=x.g.edges.filter(i=>!p.edges[i].cost);
    $('#inspect-body').innerHTML=`<p class="muted">${x.index<0?'Zero-cost firings of the selected representative execution, in chronological order.':'All zero-cost firing alternatives belonging to successful executions of this complete bound packet sequence. Connected edges preserve correlations. Cycles remain cycles; repetitions are not unfolded into infinitely many duplicate diagrams.'}</p><table><thead><tr><th>Packets sent so far</th><th>Before</th><th>Transition and binding</th><th>After</th></tr></thead><tbody>${edges.map(i=>{const e=p.edges[i];return `<tr><td>${p.nodes[e.from].position}</td><td>${stateButton(p.nodes[e.from].state)}</td><td class="mono">${esc(e.action)}</td><td>${stateButton(p.nodes[e.to].state)}</td></tr>`;}).join('')}</tbody></table>`;
  }
}
$('#content').addEventListener('click',e=>{const b=e.target.closest('[data-variant]');if(b)inspectPacket(Number(b.dataset.variant),Number(b.dataset.step),b.dataset.tab||'packet');});
$('#content').addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){const b=e.target.closest('.packet');if(b){e.preventDefault();inspectPacket(Number(b.dataset.variant),Number(b.dataset.step));}}});
$('#inspector').addEventListener('click',e=>{const t=e.target.closest('[data-inspect-tab]'),s=e.target.closest('[data-state]');if(t){inspect.tab=t.dataset.inspectTab;renderInspector();}else if(s){inspect.selected=Number(s.dataset.state);inspect.tab='markings';renderInspector();}});
$('#inspector').addEventListener('change',e=>{if(e.target.id==='state-select'){inspect.selected=Number(e.target.value);renderInspector();}else if(e.target.id==='zeros'){inspect.zeros=e.target.checked;renderInspector();}});
$('#close-inspector').onclick=()=>$('#inspector').close();
$('#query').oninput=list;$('#cost').onchange=list;$('#back').onclick=()=>history.length>1?history.back():location.hash='r=1';
window.addEventListener('hashchange',()=>{if($('#inspector').open)$('#inspector').close();render();});render();
</script></body></html>
'''


if __name__ == "__main__":
    try:
        if len(sys.argv) != 1:
            raise ValueError("Edit MODEL_FILE, GOALS and K at the top, then run without command-line arguments.")
        raise SystemExit(main())
    except (ValueError, OSError, ET.ParseError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        raise SystemExit(1)
