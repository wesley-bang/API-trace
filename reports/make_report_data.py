"""Extract the data shown on the shareable report page (reports/report_template.html).

    python reports/make_report_data.py   -> reports/report_data.json, reports/llm_stream_report.html

Only derived numbers leave the captures: no IP addresses, ports, keys or headers.
"""

import csv
import glob
import json
import re
import subprocess
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import drx_sim  # noqa: E402

TSHARK = r"C:\Program Files\Wireshark\tshark.exe"
MODELS = ["claude-haiku-5-5", "claude-opus-5-5", "gpt-5.4-nano", "gpt-5.5",
          "gemini-3.5-flash", "gemini-pro-latest", "gemma-4-31b-it"]
REPS = ["gpt-5.5", "claude-opus-5-5", "gemini-3.5-flash", "gemma-4-31b-it"]  # one per streaming style
PROMPTS = ["一個字回答", "三句話解釋 DRX", "150 字 TCP 摘要", "500 字 5G/LTE 短文", "寫 Python 程式", "20 個 Linux 指令"]
EXAMPLE_REQ = "r0004"  # first repeat of the 500-character essay prompt


def session(pattern):
    return Path(sorted(glob.glob(str(ROOT / "captures" / pattern)))[-1])


def read_csv(p):
    return list(csv.DictReader(open(p, encoding="utf-8")))


def trace(sdir):
    return [json.loads(l) for l in open(sdir / "api_trace.jsonl", encoding="utf-8")]


def fnum(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def per_request_packets(sdir):
    """{req_id: [(t_wall_ns, dir, wirelen, payload)]} for the LLM flow, using inspect's attribution."""
    out = {}
    for r in read_csv(sdir / "packets.csv"):
        if r["llm_flow"] == "True" and r["flow_req"]:
            out.setdefault(r["flow_req"], []).append((int(r["t_wall_ns"]), r["dir"], int(r["wirelen"]), int(r["payload"])))
    return out


def shorten(obj):
    """Shorten ids, signatures and other long strings; keep the generated text itself."""
    if isinstance(obj, dict):
        return {k: (v if k in ("text", "content", "thinking") else shorten(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [shorten(v) for v in obj]
    if isinstance(obj, str) and len(obj) > 24:
        return obj[:12] + "…"
    return obj


def event_kind(obj):
    """'text' / 'thought' / None for one parsed SSE data object."""
    if obj.get("type") == "content_block_delta":
        d = obj.get("delta") or {}
        return "text" if d.get("type") == "text_delta" and d.get("text") else ("thought" if d.get("type") == "thinking_delta" else None)
    for ch in obj.get("choices") or []:
        if (ch.get("delta") or {}).get("content"):
            return "text"
    for cand in obj.get("candidates") or []:
        for part in (cand.get("content") or {}).get("parts") or []:
            if part.get("text"):
                return "thought" if part.get("thought") else "text"
    return None


def raw_events(sdir, req_id):
    """One answer-text event (and, if streamed, one thinking event) of a request, from the decrypted capture."""
    reqs = {r["req_id"]: r for r in read_csv(sdir / "requests.csv")}
    q = reqs[req_id]
    ip, lport = q["remote"].rsplit(":", 1)[0], q["local"].rsplit(":", 1)[1]
    st = subprocess.run([TSHARK, "-o", "tcp.reassemble_out_of_order:TRUE", "-r", str(sdir / "traffic_with_keys.pcapng"), "-Y", f"ip.addr=={ip} && tcp.port=={lport}",
                         "-T", "fields", "-e", "tcp.stream"], capture_output=True, text=True).stdout.split()
    if not st:
        return []
    raw = subprocess.run([TSHARK, "-o", "tcp.reassemble_out_of_order:TRUE", "-r", str(sdir / "traffic_with_keys.pcapng"), "-q", "-z", f"follow,tls,raw,{st[0]}"],
                         capture_output=True, text=True).stdout
    # raw mode keeps the bytes (ascii mode turns every non-ASCII byte into "."); lines from
    # "Node 1" are tab-indented, so find which node is the server (port 443)
    node0 = re.search(r"Node 0: \S+:(\d+)", raw)
    server_indented = not (node0 and node0.group(1) == "443")
    server = b"".join(bytes.fromhex(l.strip()) for l in raw.splitlines()
                      if l.startswith("\t") == server_indented and re.fullmatch(r"[0-9a-fA-F]+", l.strip()))
    # a kept-alive connection carries every request: cut at each response status line
    nth = [r["req_id"] for r in sorted(reqs.values(), key=lambda r: int(r["t_start_wall_ns"]))
           if r["local"] == q["local"]].index(req_id)
    responses = re.split(rb"HTTP/1\.1 \d{3} [^\r\n]*\r\n", server)[1:]
    if len(responses) <= nth:
        return []
    head, _, body = responses[nth].partition(b"\r\n\r\n")
    if b"chunked" in head.lower():
        out, i = b"", 0
        while i < len(body):
            j = body.find(b"\r\n", i)
            if j < 0:
                break
            size = int(body[i:j].split(b";")[0] or b"0", 16)
            if size == 0:
                break
            out += body[j + 2:j + 2 + size]
            i = j + 2 + size + 2
        body = out
    found, ev_name = {}, None
    for line in body.decode("utf-8", "replace").splitlines():
        if line.startswith("event: "):
            ev_name = line
            continue
        if line.startswith("data: {"):
            try:
                obj = json.loads(line[6:])
            except json.JSONDecodeError:
                ev_name = None
                continue
            kind = event_kind(obj)
            if kind and kind not in found:
                body = json.dumps(shorten(obj), ensure_ascii=False, separators=(",", ":"))
                found[kind] = ((ev_name + "\n") if ev_name else "") + "data: " + body
        ev_name = None
    return [{"kind": k, "line": v} for k, v in sorted(found.items(), key=lambda kv: kv[0] != "thought")]


def main():
    data = {"prompts": PROMPTS, "reps": REPS, "models": [], "ttft": [], "cdf": {}, "example": {}, "raw": {}}
    params = dict(drx_sim.DEFAULTS)
    data["drx_params"] = params

    for m in MODELS:
        sdir = session(f"*_e2_{m}")
        reqs = read_csv(sdir / "requests.csv")
        pk = per_request_packets(sdir)
        summary, per_req, ue, _ = drx_sim.simulate(sdir, params, "llm")
        rows = read_csv(sdir / "packets.csv")
        t_zero = int(rows[0]["t_wall_ns"]) - int(float(rows[0]["t_s"]) * 1e9)

        gaps, silences, on_share = [], [], []
        for q in reqs:
            a_ns, b_ns = int(q["t_start_wall_ns"]), int(q["t_end_wall_ns"])
            t = sorted(p[0] for p in pk.get(q["req_id"], []) if a_ns - 5e8 <= p[0] <= b_ns + 5e8)
            g = np.diff(t) / 1e6 if len(t) > 1 else np.array([])
            gaps.extend(g.tolist())
            silences.append(float(g.max()) if len(g) else 0.0)
            a, b = (a_ns - t_zero) / 1e9, (b_ns - t_zero) / 1e9
            tot, on = ue.on_time(a, b)
            on_share.append(sum(on.values()) / max(b - a, 1e-9))
            pi = (int(q["req_id"][1:]) - 1) % 6
            if fnum(q["ttft_ms"]):
                data["ttft"].append({"model": m, "prompt": pi, "ttft_s": round(float(q["ttft_ms"]) / 1000, 3),
                                     "ttfb_s": round(float(q["ttfb_ms"]) / 1000, 3)})
        gaps = np.sort(np.array(gaps))
        qs = np.linspace(0, 1, 201)
        data["cdf"][m] = {"q": [round(x, 3) for x in qs.tolist()],
                          "gap_ms": [round(float(x), 3) for x in np.quantile(gaps, qs)],
                          "n": int(len(gaps)), "share_over_100ms": round(float((gaps > 100).mean()), 3)}

        cmp_row = next(r for r in read_csv(ROOT / "reports" / "batch1_models.csv") if r["model"] == m)
        data["models"].append({
            "model": m, "resolved": cmp_row["resolved"],
            "ttfb_s": round(float(cmp_row["ttfb_ms"]) / 1000, 2), "ttft_s": round(float(cmp_row["ttft_ms"]) / 1000, 2),
            "gap_p50_ms": float(cmp_row["event_gap_p50_ms"]), "chars_per_event": float(cmp_row["chars_per_text_event"]),
            "bytes_per_char": float(cmp_row["body_bytes_per_char"]), "chars_per_s": float(cmp_row["text_chars_per_s"]),
            "delayed_pct": float(cmp_row["drx_delayed_pkt_pct"]), "delay_ms": float(cmp_row["drx_delay_mean_ms"]),
            "added_ttft_ms": float(cmp_row["drx_added_ttft_ms"]),
            "max_silence_s": round(max(silences) / 1000, 1), "silences_over_10s": int(sum(s > 10000 for s in silences)),
            "radio_on_share": round(float(np.median(on_share)), 3), "requests": len(reqs),
        })

        if m in REPS:
            q = next(r for r in reqs if r["req_id"] == EXAMPLE_REQ)
            a_ns, b_ns = int(q["t_start_wall_ns"]), int(q["t_end_wall_ns"])
            evs = [r for r in trace(sdir) if r.get("type") == "sse" and r["req_id"] == EXAMPLE_REQ
                   and r["kind"] in ("text", "reasoning") and (r.get("n_chars") or r["kind"] == "reasoning")]
            hdr = next(r for r in trace(sdir) if r.get("type") == "response_headers" and r["req_id"] == EXAMPLE_REQ)
            pkts = [(round((p[0] - a_ns) / 1e6, 2), p[1], p[2]) for p in pk.get(EXAMPLE_REQ, [])
                    if a_ns - 5e8 <= p[0] <= b_ns + 5e8]
            a, b = (a_ns - t_zero) / 1e9, (b_ns - t_zero) / 1e9
            segs = [(round((s0 - a) * 1000, 1), round((s1 - a) * 1000, 1), st)
                    for s0, s1, st, _ in ue.segments if s1 > a - 0.5 and s0 < b + 3.0]
            delays = [(round((t - a) * 1000, 1), round(d * 1000, 1)) for t, down, pay, _, d in drx_sim_packets(sdir, params)
                      if down and pay > 0 and a - 0.5 <= t <= b + 0.5]
            data["example"][m] = {
                "headers_ms": hdr["t_rel_ms"], "end_ms": float(q["total_ms"]),
                "ttft_ms": fnum(q["ttft_ms"]), "text_chars": int(q["text_chars"] or 0),
                "events": [[r["t_rel_ms"], 1 if r["kind"] == "text" else 0, r.get("n_chars", 0)] for r in evs],
                "packets": pkts, "segments": segs, "delays": delays,
            }
            data["raw"][m] = raw_events(sdir, EXAMPLE_REQ)

    # OpenAI padding on/off (E1)
    obf = {}
    for tag in ("on", "off"):
        sdir = session(f"*_e1_openai_obf_{tag}")
        rq = read_csv(sdir / "requests.csv")
        obf[tag] = round(float(np.median([int(r["n_bytes"]) / int(r["text_chars"]) for r in rq])), 1)
    data["obfuscation"] = obf

    # friend-like Gemma (E3)
    rq = read_csv(session("*_e3_gemma_friendlike") / "requests.csv")
    data["friend"] = {"n": len(rq), "no_text": sum(r["text_chars"] in ("0", "") for r in rq),
                      "out_tokens": int(rq[0]["output_tokens"]), "total_s": round(float(np.median([float(r["total_ms"]) for r in rq])) / 1000, 1),
                      "stop": rq[0]["stop_reason"]}

    led = [json.loads(l) for l in open(ROOT / "captures" / "usage_ledger.jsonl", encoding="utf-8")]
    data["totals"] = {"requests": len(led), "output_tokens": sum(x["output_tokens"] for x in led)}

    out = ROOT / "reports" / "report_data.json"
    out.write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    print(f"data: {out} ({out.stat().st_size // 1024} KB)")
    tpl_path = ROOT / "reports" / "report_template.html"
    if tpl_path.exists():
        page = tpl_path.read_text(encoding="utf-8").replace("/*REPORT_DATA*/null", out.read_text(encoding="utf-8").replace("</", "<\\/"))
        (ROOT / "reports" / "llm_stream_report.html").write_text(page, encoding="utf-8")
        print("page: reports/llm_stream_report.html")


def drx_sim_packets(sdir, params):
    """Per-packet (t_s, down, payload, req, delay_s) from a fresh simulation."""
    return drx_sim.simulate(sdir, params, "llm")[3]


if __name__ == "__main__":
    main()
