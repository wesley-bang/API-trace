"""Inspect and align one recorded session.

    python tools/inspect_session.py captures/<session> [--iface ID] [--drx-ref-ms 40 100 320 10000]

Reads whatever the session contains (api_trace.jsonl, mitm_trace.jsonl,
traffic.pcapng / *.pcap) and:
  * prints per-request app-level timing (TTFB, TTFT, chunk gaps)
  * matches each request to its TCP flow in the pcap by 5-tuple
  * checks clock alignment (last packet arrival -> app chunk delay)
  * summarises inter-packet gaps against reference DRX timer values
  * exports packets.csv / chunks.csv / requests.csv
  * writes timeline.png (packet + chunk timeline, gap CDF)
"""

import argparse
import csv
import json
import mmap
import socket
import struct
import sys
from collections import Counter
from pathlib import Path

import numpy as np

from llm_stream_client import usage_tokens

SERVER_PORTS = {80, 443, 53, 853, 8000, 8080}

# validated categorical slots 1-3 (dataviz reference palette, light surface)
C_DOWN, C_UP, C_CHUNK = "#2a78d6", "#eb6834", "#1baf7a"
C_SURFACE, C_TEXT, C_TEXT2, C_GRID, C_OTHER = "#fcfcfb", "#0b0b0b", "#52514e", "#e6e5e1", "#a8a7a2"


# ------------------------------------------------------------------ traces

def load_trace(path):
    session, reqs = None, {}
    with path.open(encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            r = json.loads(line)
            t = r.get("type")
            if t == "session_start":
                session = session or r
                continue
            rid = r.get("req_id")
            if rid is None:
                continue
            q = reqs.setdefault(rid, {"req_id": rid, "source": path.stem, "start": None, "conn": {},
                                      "status": None, "chunks": [], "end": {}, "url": "",
                                      "ttft_ms": None, "reasoning_events": 0})
            if t == "request_start":
                q["start"], q["url"] = r["t_wall_ns"], r.get("url", "")
            elif t == "response_headers":
                q["conn"], q["status"] = r.get("conn") or {}, r.get("status")
            elif t in ("chunk", "ws_message"):
                if not r.get("from_client"):
                    q["chunks"].append((r["t_wall_ns"], r["nbytes"]))
            elif t == "sse":
                # TTFT = first event carrying actual answer text (recomputed so all sessions share one definition)
                if r["kind"] == "text" and r.get("n_chars") and q["ttft_ms"] is None:
                    q["ttft_ms"] = r["t_rel_ms"]
                q["reasoning_events"] += r["kind"] == "reasoning"
            elif t == "request_end":
                q["end"] = r
    return session, reqs


# ------------------------------------------------------------------ pcap

def _ts_factor(tsresol):
    """Return (mul, div) converting raw pcapng timestamp units to ns."""
    if tsresol & 0x80:
        return 10**9, 2 ** (tsresol & 0x7F)
    v = tsresol
    return (10 ** (9 - v), 1) if v <= 9 else (1, 10 ** (v - 9))


def read_pcapng(buf):
    """Yield (ts_ns, iface_id, linktype, wirelen, data) + collect interface names."""
    off, end, E = 0, len(buf), "<"
    ifaces = []
    while off + 12 <= end:
        btype = struct.unpack_from(E + "I", buf, off)[0]
        if btype == 0x0A0D0D0A:  # section header: byte order may change
            E = "<" if buf[off + 8:off + 12] == b"\x4d\x3c\x2b\x1a" else ">"
            ifaces = []
        blen = struct.unpack_from(E + "I", buf, off + 4)[0]
        if blen < 12 or off + blen > end:
            break
        body = off + 8
        if btype == 1:  # interface description
            linktype = struct.unpack_from(E + "H", buf, body)[0]
            iface = {"linktype": linktype, "tsresol": 6, "name": "", "desc": ""}
            o, oend = body + 8, off + blen - 4
            while o + 4 <= oend:
                code, ln = struct.unpack_from(E + "HH", buf, o)
                if code == 0:
                    break
                val = bytes(buf[o + 4:o + 4 + ln])
                if code == 2:
                    iface["name"] = val.decode("utf-8", "replace").rstrip("\0")
                elif code == 3:
                    iface["desc"] = val.decode("utf-8", "replace").rstrip("\0")
                elif code == 9:
                    iface["tsresol"] = val[0]
                o += 4 + ((ln + 3) & ~3)
            iface["factor"] = _ts_factor(iface["tsresol"])
            ifaces.append(iface)
            yield ("iface", len(ifaces) - 1, iface)
        elif btype == 6:  # enhanced packet
            iid, th, tl, caplen, wirelen = struct.unpack_from(E + "IIIII", buf, body)
            if iid < len(ifaces):
                mul, div = ifaces[iid]["factor"]
                ts_ns = ((th << 32) | tl) * mul // div
                yield (ts_ns, iid, ifaces[iid]["linktype"], wirelen,
                       buf[body + 20:body + 20 + caplen])
        off += blen


def read_pcap(buf):
    magic = buf[:4]
    E = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    linktype = struct.unpack_from(E + "I", buf, 20)[0]
    yield ("iface", 0, {"linktype": linktype, "name": "pcap", "desc": ""})
    off = 24
    while off + 16 <= len(buf):
        sec, frac, caplen, wirelen = struct.unpack_from(E + "IIII", buf, off)
        ts_ns = sec * 10**9 + (frac if nano else frac * 1000)
        yield (ts_ns, 0, linktype, wirelen, buf[off + 16:off + 16 + caplen])
        off += 16 + caplen


def l3_offset(linktype, d):
    if linktype == 1:  # Ethernet (+ VLAN tags)
        off, et = 14, struct.unpack_from("!H", d, 12)[0]
        while et in (0x8100, 0x88A8):
            et, off = struct.unpack_from("!H", d, off + 2)[0], off + 4
        return off if et in (0x0800, 0x86DD) else None
    return {101: 0, 228: 0, 229: 0, 12: 0, 14: 0, 113: 16, 276: 20, 0: 4, 108: 4}.get(linktype)


def parse_ip(d, off):
    """Header-only parse (robust to truncated captures)."""
    v = d[off] >> 4
    if v == 4:
        ihl = (d[off] & 15) * 4
        l4len = struct.unpack_from("!H", d, off + 2)[0] - ihl
        proto = d[off + 9]
        src = socket.inet_ntop(socket.AF_INET, bytes(d[off + 12:off + 16]))
        dst = socket.inet_ntop(socket.AF_INET, bytes(d[off + 16:off + 20]))
        l4 = off + ihl
    elif v == 6:
        l4len = struct.unpack_from("!H", d, off + 4)[0]
        proto = d[off + 6]
        src = socket.inet_ntop(socket.AF_INET6, bytes(d[off + 8:off + 24]))
        dst = socket.inet_ntop(socket.AF_INET6, bytes(d[off + 24:off + 40]))
        l4 = off + 40
    else:
        return None
    sport = dport = flags = None
    payload = l4len
    if proto == 6 and len(d) >= l4 + 14:
        sport, dport = struct.unpack_from("!HH", d, l4)
        payload, flags = l4len - (d[l4 + 12] >> 4) * 4, d[l4 + 13]
    elif proto == 17 and len(d) >= l4 + 8:
        sport, dport = struct.unpack_from("!HH", d, l4)
        payload = l4len - 8
    return proto, src, sport, dst, dport, max(payload, 0), flags


def load_packets(path):
    ifaces, pkts = {}, []
    with open(path, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as buf:
        reader = read_pcapng(buf) if buf[:4] == b"\x0a\x0d\x0d\x0a" else read_pcap(buf)
        for rec in reader:
            if rec[0] == "iface":
                ifaces[rec[1]] = rec[2]
                continue
            ts, iid, lt, wirelen, d = rec
            try:
                off = l3_offset(lt, d)
                ip = parse_ip(d, off) if off is not None else None
            except (struct.error, IndexError, ValueError, OSError):
                ip = None
            if ip:
                pkts.append((ts, iid, wirelen) + ip)
    pkts.sort(key=lambda p: p[0])
    return ifaces, pkts


# ------------------------------------------------------------------ helpers

def q(arr, p):
    return float(np.percentile(arr, p)) if len(arr) else float("nan")


def fmt(v, nd=1):
    return "-" if v is None or (isinstance(v, float) and np.isnan(v)) else f"{v:.{nd}f}"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("session")
    ap.add_argument("--iface", type=int, help="pcapng interface id to analyse (default: auto)")
    ap.add_argument("--drx-ref-ms", type=float, nargs="*", default=[40, 100, 320, 10000],
                    help="reference timer values drawn on the gap CDF")
    ap.add_argument("--no-plot", action="store_true")
    args = ap.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")

    sdir = Path(args.session)
    reqs, session_meta = {}, None
    for name in ("api_trace.jsonl", "mitm_trace.jsonl"):
        p = sdir / name
        if p.exists():
            meta, r = load_trace(p)
            session_meta = session_meta or meta
            reqs.update(r)
    shown = [r for r in reqs.values() if r["chunks"] or r["source"] == "api_trace"]
    shown.sort(key=lambda r: r["start"] or 0)

    pcap_path = next((p for p in [sdir / "traffic.pcapng", *sorted(sdir.glob("*.pcap*"))] if p.exists()), None)
    cap_info = {}
    if (sdir / "capture_info.json").exists():
        cap_info = json.loads((sdir / "capture_info.json").read_text(encoding="utf-8-sig"))

    print(f"session: {sdir}")
    if session_meta:
        print(f"  trace: provider={session_meta.get('provider', session_meta.get('source'))} "
              f"model={session_meta.get('model', '-')} http2={session_meta.get('http2', '-')}")

    # ---------------------------------------------------------- app level
    rows = []
    for r in shown:
        e = r["end"]
        t = np.array([c[0] for c in r["chunks"]], dtype=np.int64)
        gaps = np.diff(t) / 1e6 if len(t) > 1 else np.array([])
        tok = usage_tokens(e.get("usage")) or (None, None)  # output includes thinking tokens
        rows.append({
            "req_id": r["req_id"], "source": r["source"], "status": r["status"], "url": r["url"],
            "model_resolved": e.get("model_resolved", ""),
            "t_start_wall_ns": r["start"], "t_end_wall_ns": e.get("t_wall_ns"),
            "ttfb_ms": e.get("ttfb_ms"), "ttft_ms": r["ttft_ms"] if r["source"] == "api_trace" else None,
            "total_ms": e.get("total_ms"),
            "n_chunks": len(t), "n_bytes": int(sum(c[1] for c in r["chunks"])),
            "text_chars": e.get("text_chars"), "reasoning_chars": e.get("reasoning_chars"),
            "reasoning_events": r["reasoning_events"], "input_tokens": tok[0], "output_tokens": tok[1],
            "stop_reason": e.get("stop_reason"),
            "gap_p50_ms": q(gaps, 50), "gap_p90_ms": q(gaps, 90), "gap_max_ms": float(gaps.max()) if len(gaps) else float("nan"),
            "local": ":".join(map(str, (r["conn"].get("client_addr") or []))),
            "remote": ":".join(map(str, (r["conn"].get("server_addr") or []))),
            "http": r["conn"].get("http_version"), "tls": r["conn"].get("tls_version"),
            "error": (e.get("error") or "")[:300],
        })

    print(f"\n[app] {len(rows)} request(s)" + (f" ({len(reqs) - len(rows)} non-streamed flows hidden)" if len(reqs) > len(rows) else ""))
    if rows:
        print(f"  {'req':<10}{'st':>4}{'ttfb':>9}{'ttft':>9}{'total':>9}{'chunks':>7}{'bytes':>8}"
              f"{'tok':>6}{'gap50':>7}{'gap90':>7}{'gapmax':>8}  remote")
        for w in rows:
            print(f"  {w['req_id']:<10}{str(w['status']):>4}{fmt(w['ttfb_ms']):>9}{fmt(w['ttft_ms']):>9}"
                  f"{fmt(w['total_ms'], 0):>9}{w['n_chunks']:>7}{w['n_bytes']:>8}{str(w['output_tokens'] or '-'):>6}"
                  f"{fmt(w['gap_p50_ms']):>7}{fmt(w['gap_p90_ms']):>7}{fmt(w['gap_max_ms']):>8}  {w['remote']}")
            if w["error"]:
                print(f"      error: {w['error'][:160]}")

    # ---------------------------------------------------------- packet level
    pkts, ifaces, iface, req_flow = [], {}, None, {}
    if pcap_path:
        ifaces, pkts = load_packets(pcap_path)
        print(f"\n[pcap] {pcap_path.name}: {len(pkts)} IP packets")
        per_if = Counter(p[1] for p in pkts)
        for iid, n in per_if.most_common():
            i = ifaces.get(iid, {})
            print(f"  iface {iid}: {n:>7} pkts  {i.get('name', '')} {i.get('desc', '')}".rstrip())

        # flow key without local IP: (proto, local_port, remote_ip, remote_port)
        for r in shown:
            c, s = r["conn"].get("client_addr"), r["conn"].get("server_addr")
            if c and s:
                req_flow[r["req_id"]] = (6, int(c[1]), s[0], int(s[1]))
        llm_keys = set(req_flow.values())

        def key_of(p, local_is_src):
            proto, src, sport, dst, dport = p[3:8]
            return (proto, sport, dst, dport) if local_is_src else (proto, dport, src, sport)

        hits = Counter(p[1] for p in pkts if key_of(p, True) in llm_keys or key_of(p, False) in llm_keys)
        iface = args.iface if args.iface is not None else (
            hits.most_common(1)[0][0] if hits else (per_if.most_common(1)[0][0] if per_if else None))
        if req_flow and not hits:
            print("  WARNING: no packets matched the API trace 5-tuples "
                  "(proxy/loopback traffic, or capture on a different host)")
        pkts = [p for p in pkts if p[1] == iface]
        print(f"  analysing iface {iface} ({len(pkts)} pkts)")

    local_ips = set(cap_info.get("local_ips", []))
    for r in shown:
        if r["conn"].get("client_addr"):
            local_ips.add(r["conn"]["client_addr"][0])

    llm_keys = set(req_flow.values())
    server_ports = SERVER_PORTS | {k[3] for k in llm_keys}

    def direction(p):
        proto, src, sport, dst, dport = p[3:8]
        if (proto, sport, dst, dport) in llm_keys:  # known flow: local -> server
            return "up"
        if (proto, dport, src, sport) in llm_keys:
            return "down"
        src_local, dst_local = src in local_ips, dst in local_ips
        if src_local != dst_local:
            return "up" if src_local else "down"
        if sport in server_ports or dport in server_ports:  # both or neither local (e.g. loopback)
            return "down" if sport in server_ports else "up"
        return "up"

    # requests per connection, in time order: a kept-alive connection carries several
    by_key = {}
    for r in sorted(shown, key=lambda r: r["start"] or 0):
        if r["req_id"] in req_flow and r["start"]:
            by_key.setdefault(req_flow[r["req_id"]], []).append((r["start"], r["req_id"]))

    def owner(key, t):
        """The request on this connection that was most recently started at time t."""
        rid = ""
        for start, req in by_key.get(key, []):
            if start - 5e8 <= t:  # 0.5 s margin: DNS/handshake just before request_start
                rid = req
        return rid or (by_key[key][0][1] if key in by_key else "")

    pk_rows = []
    for p in pkts:
        dirn = direction(p)
        proto, src, sport, dst, dport = p[3:8]
        key = (proto, sport, dst, dport) if dirn == "up" else (proto, dport, src, sport)
        rid = owner(key, p[0])
        pk_rows.append({"t_wall_ns": p[0], "iface": p[1], "dir": dirn, "proto": proto,
                        "src": src, "sport": sport, "dst": dst, "dport": dport, "wirelen": p[2],
                        "payload": p[8], "tcp_flags": p[9], "llm_flow": key in req_flow.values(),
                        "flow_req": rid})

    # alignment: delay from last downlink payload packet to each app chunk
    if pk_rows and req_flow:
        print("\n[align] packet arrival -> app chunk delay (ms), per request")
        print(f"  {'req':<10}{'dl_pkts':>8}{'ul_pkts':>8}{'dl_bytes':>10}{'pktgap50':>9}{'pktgap90':>9}"
              f"{'delay50':>9}{'delay95':>9}{'min':>8}")
        for r in shown:
            key = req_flow.get(r["req_id"])
            if not key or not r["chunks"]:
                continue
            t0, t1 = r["start"], (r["end"].get("t_wall_ns") or r["chunks"][-1][0])
            fl = [w for w in pk_rows if w["llm_flow"] and t0 - 5e8 <= w["t_wall_ns"] <= t1 + 5e8
                  and ((w["proto"], w["sport"], w["dst"], w["dport"]) == key
                       or (w["proto"], w["dport"], w["src"], w["sport"]) == key)]
            dl = np.array([w["t_wall_ns"] for w in fl if w["dir"] == "down" and w["payload"] > 0], dtype=np.int64)
            ul = [w for w in fl if w["dir"] == "up"]
            ct = np.array([c[0] for c in r["chunks"]], dtype=np.int64)
            if len(dl) == 0:
                print(f"  {r['req_id']:<10} no downlink payload packets in window")
                continue
            idx = np.searchsorted(dl, ct, side="right") - 1
            ok = idx >= 0
            delay = (ct[ok] - dl[idx[ok]]) / 1e6
            pg = np.diff(dl) / 1e6
            print(f"  {r['req_id']:<10}{len(dl):>8}{len(ul):>8}{sum(w['wirelen'] for w in fl if w['dir'] == 'down'):>10}"
                  f"{fmt(q(pg, 50), 2):>9}{fmt(q(pg, 90), 2):>9}{fmt(q(delay, 50), 2):>9}{fmt(q(delay, 95), 2):>9}"
                  f"{fmt(float(delay.min()) if len(delay) else float('nan'), 2):>8}")
            if (~ok).any():
                print(f"      WARNING: {(~ok).sum()} chunk(s) arrived before any packet -> clocks misaligned?")

    # gap summary across ALL captured packets (the radio sees every packet)
    t_all = np.array([w["t_wall_ns"] for w in pk_rows], dtype=np.int64)
    if len(t_all) > 1:
        g = np.diff(t_all) / 1e6
        span = (t_all[-1] - t_all[0]) / 1e9
        print(f"\n[gaps] all packets on iface {iface}: {len(t_all)} pkts over {span:.1f}s")
        print(f"  {'gap >':>10}{'count':>8}{'time in such gaps':>20}")
        for ref in args.drx_ref_ms:
            sel = g > ref
            print(f"  {ref:>8.0f}ms{int(sel.sum()):>8}{g[sel].sum() / 1000:>14.2f}s ({100 * g[sel].sum() / 1000 / span:>4.1f}%)")

    # ---------------------------------------------------------- export
    t_zero = cap_info.get("t_start_wall_ns") or (session_meta or {}).get("t_wall_ns") or (
        int(t_all[0]) if len(t_all) else min((r["start"] for r in shown if r["start"]), default=0))
    if rows:
        with open(sdir / "requests.csv", "w", newline="", encoding="utf-8") as f:
            wr = csv.DictWriter(f, fieldnames=list(rows[0]))
            wr.writeheader()
            wr.writerows(rows)
        with open(sdir / "chunks.csv", "w", newline="", encoding="utf-8") as f:
            wr = csv.writer(f)
            wr.writerow(["req_id", "seq", "t_s", "t_wall_ns", "nbytes"])
            for r in shown:
                for i, (t, n) in enumerate(r["chunks"], 1):
                    wr.writerow([r["req_id"], i, f"{(t - t_zero) / 1e9:.6f}", t, n])
    if pk_rows:
        with open(sdir / "packets.csv", "w", newline="", encoding="utf-8") as f:
            wr = csv.DictWriter(f, fieldnames=["t_s", *pk_rows[0]])
            wr.writeheader()
            for w in pk_rows:
                wr.writerow({"t_s": f"{(w['t_wall_ns'] - t_zero) / 1e9:.6f}", **w})
    print(f"\nexported: {', '.join(n for n in ('requests.csv', 'chunks.csv', 'packets.csv') if (sdir / n).exists())}")

    if not args.no_plot and (rows or pk_rows):
        plot(sdir, shown, pk_rows, t_zero, args.drx_ref_ms)


def plot(sdir, shown, pk_rows, t_zero, refs):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    plt.rcParams.update({"font.size": 9, "axes.edgecolor": C_GRID, "axes.labelcolor": C_TEXT2,
                         "xtick.color": C_TEXT2, "ytick.color": C_TEXT2, "text.color": C_TEXT})
    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(13, 8), gridspec_kw={"height_ratios": [3, 2]},
                                   facecolor=C_SURFACE)
    for ax in (ax1, ax2):
        ax.set_facecolor(C_SURFACE)
        ax.grid(True, color=C_GRID, linewidth=0.6)
        ax.set_axisbelow(True)
        for s in ("top", "right"):
            ax.spines[s].set_visible(False)

    ts = lambda t: (np.asarray(t, dtype=np.int64) - t_zero) / 1e9
    # scale to the LLM flow; other traffic may contain >MTU "packets" from send offload (LSO)
    ymax = max([w["wirelen"] for w in pk_rows if w["llm_flow"]] + [1514])

    last_end, level = -1e18, 0
    for r in shown:
        if r["start"] and r["end"].get("t_wall_ns"):
            a, b = ts([r["start"], r["end"]["t_wall_ns"]])
            ax1.axvspan(a, b, color=C_GRID, alpha=0.5, linewidth=0)
            level = (level + 1) % 3 if a < last_end else 0  # stagger overlapping labels
            last_end = max(last_end, b) if level else b
            ax1.text(a, -ymax * (1.12 - 0.09 * level), r["req_id"], fontsize=7, color=C_TEXT2, va="bottom")

    groups = [("other traffic", C_OTHER, lambda w: not w["llm_flow"]),
              ("LLM downlink", C_DOWN, lambda w: w["llm_flow"] and w["dir"] == "down"),
              ("LLM uplink", C_UP, lambda w: w["llm_flow"] and w["dir"] == "up")]
    for label, color, sel in groups:
        sub = [w for w in pk_rows if sel(w)]
        if not sub:
            continue
        x = ts([w["t_wall_ns"] for w in sub])
        y = np.array([min(w["wirelen"], ymax) if w["dir"] == "down" else -min(w["wirelen"], ymax) for w in sub])
        ax1.vlines(x, 0, y, color=color, linewidth=1.0, label=f"{label} ({len(sub)})")

    ct = [c[0] for r in shown for c in r["chunks"]]
    if ct:
        ax1.plot(ts(ct), np.full(len(ct), ymax * 1.08), "|", color=C_CHUNK, markersize=10,
                 markeredgewidth=1.5, label=f"app chunk arrival ({len(ct)})")
    ax1.axhline(0, color=C_TEXT2, linewidth=0.6)
    ax1.set_ylim(-ymax * 1.15, ymax * 1.15)
    ax1.set_xlabel("time since capture start (s)" if pk_rows else "time since session start (s)")
    if pk_rows:
        ax1.set_ylabel("packet size, bytes  (+ downlink / - uplink)")
    else:
        ax1.set_yticks([])
    ax1.set_title("Packet and app-chunk timeline" if pk_rows else "App-chunk timeline (no pcap in session)",
                  loc="left", color=C_TEXT, fontsize=11)
    ax1.legend(loc="lower right", frameon=False, fontsize=8)

    def cdf(ax, gaps_ms, color, label):
        g = np.sort(gaps_ms[gaps_ms > 0])
        if len(g):
            ax.step(g, np.arange(1, len(g) + 1) / len(g), where="post", color=color, linewidth=2,
                    label=f"{label} (n={len(g)}, p50={np.median(g):.1f}ms)")

    t_all = np.array([w["t_wall_ns"] for w in pk_rows], dtype=np.int64)
    t_dl = np.array([w["t_wall_ns"] for w in pk_rows if w["llm_flow"] and w["dir"] == "down" and w["payload"] > 0],
                    dtype=np.int64)
    chunk_gaps = np.concatenate([np.diff(np.array([c[0] for c in r["chunks"]], dtype=np.int64)) / 1e6
                                 for r in shown if len(r["chunks"]) > 1] or [np.array([])])
    cdf(ax2, np.diff(t_all) / 1e6 if len(t_all) > 1 else np.array([]), C_TEXT2, "all packets")
    cdf(ax2, np.diff(t_dl) / 1e6 if len(t_dl) > 1 else np.array([]), C_DOWN, "LLM downlink payload packets")
    cdf(ax2, chunk_gaps, C_CHUNK, "app chunks (within request)")
    ax2.set_xscale("log")
    for ref in refs:
        ax2.axvline(ref, color=C_TEXT2, linestyle="--", linewidth=0.8, alpha=0.6)
        ax2.text(ref, 1.02, f"{ref:g}ms", fontsize=7, color=C_TEXT2, ha="center", va="bottom")
    ax2.set_ylim(0, 1.08)
    ax2.set_xlabel("inter-arrival gap (ms, log)")
    ax2.set_ylabel("CDF")
    ax2.set_title("Inter-arrival gaps vs reference timer values (dashed)", loc="left", color=C_TEXT, fontsize=11, pad=14)
    if ax2.get_legend_handles_labels()[0]:
        ax2.legend(loc="upper left", frameon=False, fontsize=8)

    fig.tight_layout()
    out = sdir / "timeline.png"
    fig.savefig(out, dpi=130, facecolor=C_SURFACE)
    print(f"plot: {out}")


if __name__ == "__main__":
    main()
