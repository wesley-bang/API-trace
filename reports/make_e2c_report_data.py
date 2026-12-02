"""Extract the data shown on the 4G report page (reports/e2c_report_template.html).

    python reports/make_e2c_report_data.py   -> reports/e2c_report_data.json, reports/e2c_4g_report.html

Compares the batch 1 provider/model matrix on wired Ethernet (e2_*) with the same matrix over iPhone 4G USB
tethering (e2c_*). Needs reports/batch1_models.csv, batch1_drx.csv, e2c_models.csv, e2c_drx.csv,
e2_rtt_probe.csv, e2c_rtt_probe.csv and e2c_wake_backlog.csv (written by the tools in tools/).
Only derived numbers leave the captures: no IP addresses, ports, keys or headers.
"""

import glob
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "reports"))
from make_e4_report_data import idle_capture  # noqa: E402
from make_report_data import MODELS, PROMPTS, fnum, read_csv, trace  # noqa: E402

REPORTS = ROOT / "reports"
CURVE_MODEL, CURVE_WINDOW_MS = "gemini-pro-latest", 3000


def sdir(fam, model):
    return Path(sorted(glob.glob(str(ROOT / "captures" / f"*_{fam}_{model}")))[-1])


def metrics(row):
    return {"ttfb_s": round(float(row["ttfb_ms"]) / 1000, 2), "ttft_s": round(float(row["ttft_ms"]) / 1000, 2),
            "total_s": round(float(row["total_ms"]) / 1000, 2), "gap_p50_ms": float(row["event_gap_p50_ms"]),
            "chars_per_event": float(row["chars_per_text_event"]), "bytes_per_char": float(row["body_bytes_per_char"]),
            "chars_per_s": float(row["text_chars_per_s"]), "output_tokens": fnum(row["output_tokens"])}


def drx_rows(path, fam):
    out = {}
    for r in read_csv(path):
        if f"_{fam}_" in r["session"]:
            out[r["session"].split(f"_{fam}_", 1)[1]] = {
                "added_ttft_ms": fnum(r["req_added_ttft_ms_avg"]), "delayed_pct": fnum(r["req_delayed_pkt_pct_avg"]),
                "energy_j": fnum(r["req_energy_j_avg"]), "promotions": int(r["promotions"])}
    return out


def llm_rtt(fam):
    """RTT probes on the LLM connection only, as [gap_s, rtt_ms, kind, model]; remote addresses stay behind."""
    remotes = {}
    for m in MODELS:
        d = sdir(fam, m)
        remotes[d.name] = ({q["remote"].rsplit(":", 1)[0] for q in read_csv(d / "requests.csv")}, m)
    pts = []
    for r in read_csv(REPORTS / f"{fam}_rtt_probe.csv"):
        hit = remotes.get(r["session"])
        if hit and r["remote"] in hit[0] and r["gap_s"] and r["gap_approx"] == "False":
            pts.append([round(float(r["gap_s"]), 4), float(r["rtt_ms"]), r["kind"], hit[1]])
    return pts


def pooled_style(fam, model):
    """Streaming style over all 18 requests pooled (stabler than a median of per-request ratios)."""
    recs = trace(sdir(fam, model))
    ev = [r for r in recs if r["type"] == "sse" and r["kind"] == "text" and r.get("n_chars")]
    gaps = []
    for rid in {r["req_id"] for r in ev}:
        ts = sorted({r["t_rel_ms"] for r in ev if r["req_id"] == rid})
        gaps += [b - a for a, b in zip(ts, ts[1:])]
    gaps.sort()
    ends = [r for r in recs if r["type"] == "request_end"]
    chars = sum(r["n_chars"] for r in ev)
    return {"chars_per_event": round(chars / len(ev), 2), "gap_p50_ms": round(gaps[len(gaps) // 2], 1),
            "bytes_per_char": round(sum(e["n_bytes"] for e in ends) / max(1, sum(e["text_chars"] for e in ends)), 1)}


def chunk_times(fam, model, req):
    recs = trace(sdir(fam, model))
    ch = [r["t_rel_ms"] for r in recs if r["type"] == "chunk" and r["req_id"] == req]
    return [round(t - ch[0], 1) for t in ch if t - ch[0] <= CURVE_WINDOW_MS]


def main():
    w_models = {r["model"]: r for r in read_csv(REPORTS / "batch1_models.csv")}
    c_models = {r["model"]: r for r in read_csv(REPORTS / "e2c_models.csv")}
    w_drx, c_drx = drx_rows(REPORTS / "batch1_drx.csv", "e2"), drx_rows(REPORTS / "e2c_drx.csv", "e2c")
    backlog = read_csv(REPORTS / "e2c_wake_backlog.csv")

    data = {"prompts": PROMPTS, "models": [], "ttft": [], "curves": []}
    for m in MODELS:
        sil = {n: [float(b["silence_s"]) for b in backlog if b["model"] == m and b["net"] == n] for n in ("wired", "cell")}
        data["models"].append({
            "model": m, "resolved": c_models[m]["resolved"],
            "w": metrics(w_models[m]), "c": metrics(c_models[m]),
            "drx_w": w_drx[m], "drx_c": c_drx[m],
            "style_w": pooled_style("e2", m), "style_c": pooled_style("e2c", m),
            "long_silences": {n: sum(s >= 10 for s in v) for n, v in sil.items()},
            "requests": {n: len(v) for n, v in sil.items()},
        })
        for fam, net in (("e2", "wired"), ("e2c", "cell")):
            for q in read_csv(sdir(fam, m) / "requests.csv"):
                if fnum(q["ttft_ms"]):
                    data["ttft"].append({"model": m, "net": net, "prompt": (int(q["req_id"][1:]) - 1) % 6,
                                         "ttft_s": round(float(q["ttft_ms"]) / 1000, 3),
                                         "ttfb_s": round(float(q["ttfb_ms"]) / 1000, 3)})

    data["backlog"] = [[b["model"], b["net"], float(b["silence_s"]), float(b["backlog_s"])] for b in backlog]
    for b in backlog:  # the long-silence requests of one model, with their wired twins
        if b["model"] == CURVE_MODEL and b["net"] == "cell" and float(b["silence_s"]) >= 10:
            twin = next(x for x in backlog if x["model"] == CURVE_MODEL and x["net"] == "wired" and x["req"] == b["req"])
            data["curves"].append({"req": b["req"], "prompt": (int(b["req"][1:]) - 1) % 6,
                                   "silence_c": float(b["silence_s"]), "silence_w": float(twin["silence_s"]),
                                   "backlog_c": float(b["backlog_s"]),
                                   "cell": chunk_times("e2c", CURVE_MODEL, b["req"]),
                                   "wired": chunk_times("e2", CURVE_MODEL, b["req"])})
    data["rtt"] = {"wired": llm_rtt("e2"), "cell": llm_rtt("e2c")}
    data["idle"] = idle_capture("*_e2c_bg_idle60", 60)
    run = json.loads(open(sdir("e2c", MODELS[0]) / "session.json", encoding="utf-8").read())
    data["run"] = {"date": "2026-12-03", "network": "iPhone 4G（USB 網路共享）", "note": run.get("note", "")}

    led = [json.loads(l) for l in open(ROOT / "captures" / "usage_ledger.jsonl", encoding="utf-8")]
    e2c = [x for x in led if "_e2c_" in x["session"]]
    data["totals"] = {"requests": len(e2c), "output_tokens": sum(x["output_tokens"] or 0 for x in e2c)}

    out = REPORTS / "e2c_report_data.json"
    out.write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    print(f"data: {out} ({os.path.getsize(out) // 1024} KB)")
    tpl = REPORTS / "e2c_report_template.html"
    if tpl.exists():
        page = tpl.read_text(encoding="utf-8").replace("/*REPORT_DATA*/null", out.read_text(encoding="utf-8").replace("</", "<\\/"))
        (REPORTS / "e2c_4g_report.html").write_text(page, encoding="utf-8")
        print("page: reports/e2c_4g_report.html")


if __name__ == "__main__":
    main()
