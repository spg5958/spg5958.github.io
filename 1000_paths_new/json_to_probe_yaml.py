#!/usr/bin/env python3
"""Convert a probes .jsonl file into cendpi-style .yml files (one per probe).

This supplied converter uses automatic sender SEQ/ACK: source numbers are
comments; this converter does not evaluate symbolic CPN header choices.
It also adds SYN options; its YAML is not an exact replay of the CPN headers.
Only default input/output paths were changed for this bundle.

Edit the two parameters below, then run:
    python3 json_to_probe_yaml.py
"""
import base64
import json
import os
import re
import sys
from pathlib import Path

# ---------------- Parameters ----------------
HERE = Path(__file__).resolve().parent
INPUT_JSON_FILE = HERE / "results" / "tcp_probes.jsonl"
# For every ISN variant, use "tcp_probes_color_variants.jsonl" above.
OUTPUT_FOLDER = HERE / "yaml_output"  # created if missing
# --------------------------------------------

HEADER = """# yaml-language-server: $schema=./../cendpi-schema.json
protocol: both
message:
  http:
    request: "GET / HTTP/1.1\\r\\nHost: ${}\\r\\nUser-Agent: curl/8.11.1\\r\\nAccept: */*\\r\\n\\r\\n"
  tls:
    clientHelloConfig:
      chVersion: "0303"
    records:
      - contentType: "16"
        recordVersion: "0301"
        payloadType: "clienthello"
        offset: 0
        length: -1

packets:
"""

SYN_OPTIONS = """      tcpOptions:
        - tcpOptionType: 1
        - tcpOptionType: 1
        - tcpOptionType: 2
          tcpOptionLength: 4
          tcpOptionData: "05B4"
        - tcpOptionType: 3
          tcpOptionLength: 3
          tcpOptionData: "06"
"""

FLAG_ORDER = ["SYN", "ACK", "PSH", "FIN", "RST", "URG", "ECE"]


def packet_yaml(pkt, first_outgoing_syn_done):
    incoming = bool(pkt.get("Incoming"))
    ip = pkt.get("IP") or {}
    tcp = pkt.get("TCP") or {}
    flags = tcp.get("Flags") or {}

    out = []
    out.append("  - ethernet:")
    out.append("    ip:")
    out.append("      tos: 0")
    out.append(f"      ttl: {ip.get('TTL') if ip.get('TTL') is not None else 64}")
    # cendpi uses id 0 for packets whose id is not client-controlled (incoming)
    ip_id = ip.get("ID")
    out.append(f"      id: {0 if incoming or ip_id is None else ip_id}")
    out.append("    tcp:")
    win = tcp.get("Window")
    out.append(f"      window: {win if win is not None else 2056}")
    out.append("      flags:")
    for name in FLAG_ORDER:
        if flags.get(name):
            out.append(f"        {name.lower()}: true")
    if not any(flags.get(n) for n in FLAG_ORDER):
        out.append("        {}")
    text = "\n".join(out) + "\n"

    if flags.get("SYN"):
        text += SYN_OPTIONS

    extra = []
    ack = tcp.get("Ack")
    seq = tcp.get("Seq")
    if ack == 0 and not flags.get("ACK"):
        extra.append("      zeroAck: true")
    elif ack not in (None, 0):
        extra.append(f"      # source Ack: {ack}")
    if seq is not None:
        extra.append(f"      # source Seq: {seq}")
    data = tcp.get("Data")
    if data:
        raw = base64.b64decode(data)
        extra.append(f'      dataString: "{raw.hex()}"')
    text += "\n".join(extra) + ("\n" if extra else "")

    if incoming:
        text += "    serverPacket: true\n"
    text += "    delay: 1\n"
    return text


def probe_yaml(rec):
    parts = [f"strategy: {rec['Probe']}\n" if False else ""]
    body = HEADER
    pkts = [packet_yaml(p, False) for p in rec.get("Packets", [])]
    return f"# label: {rec.get('Label')}\n" + body + "\n".join(pkts)


def safe_name(name):
    # keep [ ] ; : (same style as existing files), strip path separators / illegal chars
    return re.sub(r'[\\/<>"|?*\x00-\x1f]', "_", name)


def main():
    os.makedirs(OUTPUT_FOLDER, exist_ok=True)
    n = 0
    with open(INPUT_JSON_FILE, encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as e:
                print(f"line {lineno}: invalid JSON ({e}); skipped", file=sys.stderr)
                continue
            if not isinstance(rec.get("Packets"), list):
                raise ValueError(f"line {lineno}: expected TCP packet JSON with a Packets array; generic CPN firing JSON cannot be converted")
            path = os.path.join(OUTPUT_FOLDER, safe_name(rec["Probe"]) + ".yml")
            with open(path, "w", encoding="utf-8", newline="\n") as out:
                out.write(probe_yaml(rec))
            n += 1
    print(f"Wrote {n} yml files to {OUTPUT_FOLDER}")


if __name__ == "__main__":
    main()
