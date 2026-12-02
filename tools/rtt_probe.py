"""Infer the radio state from the PC side: RTT of each uplink packet vs. how long the link was idle before it.

    python tools/rtt_probe.py captures/<s1> captures/<s2> ... [--remote 172.217.] [--list] [--out rtt.csv]

On a cellular link the RTT of a packet sent after an idle gap includes whatever the radio needs to wake
up: almost nothing when it is still active, the SR/grant wait in connected-mode DRX, and RACH + RRC
connection setup (tens to hundreds of ms) once the network has released the connection to RRC_IDLE.
Probes are uplink TCP segments (data, SYN, FIN, keep-alive) with the server ACK that Wireshark matches to
them (tcp.analysis.ack_rtt), and DNS queries with their responses. The idle gap is the time since the
previous WAN packet in either direction, measured before the first packet of the uplink burst the probe
belongs to (a request is often several back-to-back segments acked once); multicast, broadcast and
link-local packets are ignored.
Sessions are read in the order given; the gap before a session's first packet is taken from the end of the
previous session's capture (marked "~", since nothing was captured in between).

Reads traffic.pcapng (record.py sessions) or bg.pcapng (idle baselines); needs tshark.
"""

import argparse
import csv
import ipaddress
import statistics as st
import subprocess
from collections import Counter, defaultdict
from pathlib import Path

from dumpcap_capture import find_tool

BURST_S = 0.02  # uplink packets closer than this count as one burst
BUCKETS = [(0, 0.1, "<0.1 s"), (0.1, 1, "0.1-1 s"), (1, 5, "1-5 s"), (5, 10, "5-10 s"), (10, 1e9, ">10 s")]
FIELDS = ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "tcp.len", "tcp.flags.syn", "tcp.flags.fin",
          "tcp.analysis.acks_frame", "tcp.analysis.ack_rtt", "dns.id", "dns.flags.response"]


def is_wan(addr):
    try:
        a = ipaddress.ip_address(addr)
    except ValueError:
        return False
    return not (a.is_multicast or a.is_link_local or a.is_unspecified or addr == "255.255.255.255")


def read_packets(pcap):
    cmd = [find_tool("tshark"), "-r", str(pcap), "-Y", "ip", "-T", "fields", "-E", "occurrence=f"]
    for f in FIELDS:
        cmd += ["-e", f]
    out = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace").stdout
    rows = []
    for line in out.splitlines():
        v = dict(zip(FIELDS, line.split("\t")))
        if is_wan(v["ip.src"]) and is_wan(v["ip.dst"]):
            v["t"] = float(v["frame.time_epoch"])
            rows.append(v)
    return rows


def probes(rows, prev_end):
    """Yield (frame time, kind, remote, gap_before_s, gap_is_approx, rtt_ms) for each matched uplink packet."""
    if not rows:
        return
    local = Counter(a for r in rows for a in (r["ip.src"], r["ip.dst"]) if ipaddress.ip_address(a).is_private)
    local = local.most_common(1)[0][0] if local else None
    by_frame = {r["frame.number"]: i for i, r in enumerate(rows)}

    def gap(i):
        # A request often leaves as several back-to-back segments and the server acks only the last one,
        # so measure the idle time before the first segment of that uplink burst.
        while i > 0 and rows[i - 1]["ip.src"] == local and rows[i]["t"] - rows[i - 1]["t"] < BURST_S:
            i -= 1
        if i > 0:
            return rows[i]["t"] - rows[i - 1]["t"], False
        return (rows[0]["t"] - prev_end, True) if prev_end else (None, True)

    for r in rows:  # TCP: server packet acking an uplink packet
        if r["ip.dst"] == local and r["tcp.analysis.ack_rtt"] and r["tcp.analysis.acks_frame"] in by_frame:
            i = by_frame[r["tcp.analysis.acks_frame"]]
            u = rows[i]
            kind = "SYN" if u["tcp.flags.syn"] in ("1", "True") else "FIN" if u["tcp.flags.fin"] in ("1", "True") \
                else "DATA" if u["tcp.len"] not in ("", "0") else "ACK"
            g, approx = gap(i)
            yield u["t"], kind, u["ip.dst"], g, approx, float(r["tcp.analysis.ack_rtt"]) * 1000
    queries = {}
    for i, r in enumerate(rows):  # DNS
        if not r["dns.id"]:
            continue
        if r["dns.flags.response"] in ("0", "False"):
            queries.setdefault(r["dns.id"], i)
        elif r["dns.id"] in queries:
            q = queries.pop(r["dns.id"])
            g, approx = gap(q)
            yield rows[q]["t"], "DNS", rows[q]["ip.dst"], g, approx, (r["t"] - rows[q]["t"]) * 1000


def bucket(g):
    return next(name for lo, hi, name in BUCKETS if g is not None and lo <= g < hi) if g is not None else "unknown"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("sessions", nargs="+")
    ap.add_argument("--remote", help="only probes to remote addresses starting with this (gaps still count all traffic)")
    ap.add_argument("--list", action="store_true", help="print every probe")
    ap.add_argument("--out", help="write all probes to this CSV")
    args = ap.parse_args()

    allp, prev_end = [], None
    for s in map(Path, args.sessions):
        pcap = next((s / n for n in ("traffic.pcapng", "bg.pcapng") if (s / n).exists()), None)
        if pcap is None:
            print(f"skip {s.name}: no pcap")
            continue
        rows = read_packets(pcap)
        ps = sorted(p for p in probes(rows, prev_end) if not args.remote or p[2].startswith(args.remote))
        t0 = rows[0]["t"] if rows else 0
        print(f"{s.name}: {len(rows)} WAN pkts, {len(ps)} probes")
        for t, kind, remote, g, approx, rtt in ps:
            allp.append({"session": s.name, "t_rel_s": round(t - t0, 3), "kind": kind, "remote": remote,
                         "gap_s": None if g is None else round(g, 3), "gap_approx": approx, "rtt_ms": round(rtt, 1)})
            if args.list:
                gs = "?" if g is None else f"{'~' if approx else ''}{g:.2f}"
                print(f"   t={t - t0:7.2f}s {kind:4} {remote:15} gap={gs:>7}s rtt={rtt:7.1f}ms")
        if rows:
            prev_end = rows[-1]["t"]

    print(f"\n{'idle gap before':<16}{'n':>5}{'rtt p50':>10}{'p90':>9}{'max':>9}   kinds")
    groups = defaultdict(list)
    for p in allp:
        groups[bucket(p["gap_s"])].append(p)
    for _, _, name in BUCKETS + [(0, 0, "unknown")]:
        g = groups.get(name)
        if not g:
            continue
        r = sorted(p["rtt_ms"] for p in g)
        p90 = r[min(len(r) - 1, int(0.9 * len(r)))]
        kinds = ",".join(f"{k}{n}" for k, n in Counter(p["kind"] for p in g).most_common())
        print(f"{name:<16}{len(r):>5}{st.median(r):>10.1f}{p90:>9.1f}{r[-1]:>9.1f}   {kinds}")
    if args.out and allp:
        with open(args.out, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(allp[0]))
            w.writeheader()
            w.writerows(allp)
        print(f"written: {args.out}")


if __name__ == "__main__":
    main()
