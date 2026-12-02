"""Extract the data shown on the E4 report page (reports/e4_report_template.html).

    python reports/make_e4_report_data.py   -> reports/e4_report_data.json, reports/e4_thinking_report.html

E4 = Gemini thinking settings, wired (e4 x5 client-only, e4p x3 with packets) and iPhone USB tethering
(e4c x3 with packets). Only derived numbers leave the captures: no IP addresses, ports, keys or headers.
"""

import glob
import json
import statistics as st
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "reports"))
import drx_sim  # noqa: E402
import rtt_probe  # noqa: E402
from make_report_data import fnum, read_csv, trace  # noqa: E402

SETTINGS = ["min", "default", "show", "high_show"]
# session-name suffix per setting, per run family
SUFFIX = {
    "e4": {"min": "gemini_think_min", "default": "default", "show": "gemini_think_show", "high_show": "gemini_think_high_show"},
    "e4p": {s: s for s in SETTINGS},
    "e4c": {s: s for s in SETTINGS},
}
GEMINI = "172.217."  # remote prefix of the Gemini endpoint in these captures (used for filtering only)


def sdir(fam, setting):
    hits = sorted(glob.glob(str(ROOT / "captures" / f"*_{fam}_think_{SUFFIX[fam][setting]}")))
    return Path(hits[-1])


def request_rows(fam, setting, net):
    d = sdir(fam, setting)
    recs = trace(d)
    pk = [p for p in read_csv(d / "packets.csv") if p["llm_flow"] == "True"] if (d / "packets.csv").exists() else None
    out = []
    for e in (r for r in recs if r["type"] == "request_end"):
        rid = e["req_id"]
        setup_ms = None
        if pk is not None:  # request start -> last uplink payload before the response headers (DNS + TCP + TLS + request)
            t0 = next(r["t_wall_ns"] for r in recs if r["type"] == "request_start" and r["req_id"] == rid)
            h = next(r["t_wall_ns"] for r in recs if r["type"] == "response_headers" and r["req_id"] == rid)
            ul = [int(p["t_wall_ns"]) for p in pk if p["flow_req"] == rid and p["dir"] == "up"
                  and int(p["payload"]) > 0 and t0 <= int(p["t_wall_ns"]) <= h]
            setup_ms = round((max(ul) - t0) / 1e6, 1) if ul else None
        chunks = [r["t_rel_ms"] for r in recs if r["type"] == "chunk" and r["req_id"] == rid]
        gaps = [chunks[0]] + [b - a for a, b in zip(chunks, chunks[1:])] if chunks else []
        sse = [r for r in recs if r["type"] == "sse" and r["req_id"] == rid]
        u = e["usage"] or {}
        out.append({
            "net": net, "fam": fam, "setting": setting, "req": rid,
            "think_tok": u.get("thoughtsTokenCount", 0), "ans_tok": u.get("candidatesTokenCount"),
            "ttfb_s": round(e["ttfb_ms"] / 1000, 3), "ttft_s": round(e["ttft_ms"] / 1000, 3),
            "total_s": round(e["total_ms"] / 1000, 3), "bytes": e["n_bytes"],
            "thought_events": sum(r["kind"] == "reasoning" for r in sse),
            "text_events": sum(1 for r in sse if r["kind"] == "text" and r.get("n_chars")),
            "max_silence_s": round(max(gaps) / 1000, 2) if gaps else None,
            "setup_ms": setup_ms,
        })
    return out


def example(setting):
    """Cellular request with the median TTFT: events, simulated radio states and per-packet DRX delay."""
    d = sdir("e4c", setting)
    recs = trace(d)
    reqs = read_csv(d / "requests.csv")
    q = sorted(reqs, key=lambda r: float(r["ttft_ms"]))[len(reqs) // 2]
    rid = q["req_id"]
    evs = [r for r in recs if r["type"] == "sse" and r["req_id"] == rid
           and r["kind"] in ("text", "reasoning") and (r.get("n_chars") or r["kind"] == "reasoning")]
    hdr = next(r for r in recs if r["type"] == "response_headers" and r["req_id"] == rid)
    thought = next((r.get("text", "") for r in evs if r["kind"] == "reasoning" and r.get("text")), "")

    params = dict(drx_sim.DEFAULTS)
    _, _, ue, pk = drx_sim.simulate(d, params, "llm")
    rows = read_csv(d / "packets.csv")
    t_zero = int(rows[0]["t_wall_ns"]) - int(float(rows[0]["t_s"]) * 1e9)
    a = (int(q["t_start_wall_ns"]) - t_zero) / 1e9
    b = (int(q["t_end_wall_ns"]) - t_zero) / 1e9
    segs = [(round((s0 - a) * 1000, 1), round((s1 - a) * 1000, 1), stt)
            for s0, s1, stt, _ in ue.segments if s1 > a - 0.5 and s0 < b + 3.0]
    delays = [(round((t - a) * 1000, 1), round(dl * 1000, 1)) for t, down, pay, req, dl in pk
              if down and pay > 0 and req == rid and a - 0.5 <= t <= b + 0.5]
    return {
        "req": rid, "headers_ms": hdr["t_rel_ms"], "ttft_ms": fnum(q["ttft_ms"]), "end_ms": float(q["total_ms"]),
        "events": [[r["t_rel_ms"], 1 if r["kind"] == "text" else 0, r.get("n_chars", 0)] for r in evs],
        "segments": segs, "delays": delays,
        "thought_sample": thought[:260],
    }


def rtt_points(fam):
    pts, prev_end = [], None
    for s in SETTINGS:
        d = sdir(fam, s)
        rows = rtt_probe.read_packets(d / "traffic.pcapng")
        for t, kind, remote, g, approx, rtt in rtt_probe.probes(rows, prev_end):
            if remote.startswith(GEMINI) and g is not None and not approx:
                pts.append([round(g, 4), round(rtt, 1), kind])
        if rows:
            prev_end = rows[-1]["t"]
    return pts


def drx_rows(fam, net):
    out = []
    for s in SETTINGS:
        summary, per_req, _, _ = drx_sim.simulate(sdir(fam, s), dict(drx_sim.DEFAULTS), "llm")
        out.append({"net": net, "setting": s, "energy_j": summary["req_energy_j_avg"],
                    "added_ttft_ms": summary["req_added_ttft_ms_avg"], "delay_ms": summary["req_delay_mean_ms_avg"],
                    "delayed_pct": summary["req_delayed_pkt_pct_avg"],
                    "radio_on_s": round(st.mean(r["radio_on_s"] for r in per_req), 2),
                    "stream_s": summary["req_stream_s_avg"]})
    return out


def idle_capture(pattern, seconds):
    """WAN packets and silent gaps of a fixed-length idle capture (bg.pcapng)."""
    pcap = Path(sorted(glob.glob(str(ROOT / "captures" / pattern)))[-1]) / "bg.pcapng"
    rows = rtt_probe.read_packets(pcap)
    first = subprocess.run([rtt_probe.find_tool("tshark"), "-r", str(pcap), "-c", "1", "-T", "fields", "-e", "frame.time_epoch"],
                           capture_output=True, text=True).stdout.strip()
    start = float(first)
    edges = [start] + [r["t"] for r in rows] + [start + seconds]
    gaps = [y - x for x, y in zip(edges, edges[1:])]
    return {"seconds": seconds, "wan_pkts": len(rows), "longest_gap_s": round(max(gaps), 1),
            "share_in_gaps_over_10s": round(sum(g for g in gaps if g > 10) / seconds, 2)}


def main():
    data = {"settings": SETTINGS, "requests": [], "example": {}, "drx": [], "drx_params": dict(drx_sim.DEFAULTS)}
    for s in SETTINGS:
        data["requests"] += request_rows("e4", s, "wired") + request_rows("e4p", s, "wired") + request_rows("e4c", s, "cell")
        data["example"][s] = example(s)
    data["rtt"] = {"wired": rtt_points("e4p"), "cell": rtt_points("e4c")}
    data["drx"] = drx_rows("e4p", "wired") + drx_rows("e4c", "cell")
    data["idle"] = {"claude_idle": idle_capture("2026????_??????_bg_idle60", 60),
                    "vscode_closed": idle_capture("*_e4c_bg_idle60", 60)}

    led = [json.loads(l) for l in open(ROOT / "captures" / "usage_ledger.jsonl", encoding="utf-8")]
    e4 = [x for x in led if any(k in x["session"] for k in ("_e4_", "_e4p_", "_e4c_", "_smoke_"))]
    data["totals"] = {"requests": len(e4), "output_tokens": sum(x["output_tokens"] or 0 for x in e4)}

    out = ROOT / "reports" / "e4_report_data.json"
    out.write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    print(f"data: {out} ({out.stat().st_size // 1024} KB)")
    tpl = ROOT / "reports" / "e4_report_template.html"
    if tpl.exists():
        page = tpl.read_text(encoding="utf-8").replace("/*REPORT_DATA*/null", out.read_text(encoding="utf-8").replace("</", "<\\/"))
        (ROOT / "reports" / "e4_thinking_report.html").write_text(page, encoding="utf-8")
        print("page: reports/e4_thinking_report.html")


if __name__ == "__main__":
    main()
