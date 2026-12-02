"""Compare recorded sessions side by side (one row per session / model).

    python tools/compare_sessions.py captures/<s1> captures/<s2> ... --out reports/batch1

Needs requests.csv (inspect_session.py) and, optionally, drx_requests.csv
(drx_sim.py). Writes <out>.csv and <out>.png. Values are medians over the
session's requests; text metrics skip requests that produced no answer text.
"""

import argparse
import csv
import json
from pathlib import Path

import numpy as np

TRUNCATED = {"max_tokens", "length", "MAX_TOKENS"}
PROVIDER_COLOR = {"anthropic": "#2a78d6", "openai": "#eb6834", "gemini": "#1baf7a"}  # validated slots 1-3


def med(vals):
    vals = [float(v) for v in vals if v not in (None, "", "nan")]
    vals = [v for v in vals if not np.isnan(v)]
    return round(float(np.median(vals)), 2) if vals else None


def session_row(sdir):
    meta = json.loads(open(sdir / "api_trace.jsonl", encoding="utf-8").readline())
    reqs = list(csv.DictReader(open(sdir / "requests.csv", encoding="utf-8")))
    text_events = {}
    with open(sdir / "api_trace.jsonl", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r.get("type") == "sse" and r["kind"] == "text" and r.get("n_chars"):
                text_events[r["req_id"]] = text_events.get(r["req_id"], 0) + 1
    ok = [q for q in reqs if q["status"] == "200"]
    texty = [q for q in ok if q["text_chars"] not in ("", "0", "None")]
    row = {
        "session": sdir.name, "provider": meta["provider"], "model": meta["model"],
        "resolved": next((q["model_resolved"] for q in ok if q.get("model_resolved")), ""),
        "requests": len(reqs), "ok": len(ok), "no_text": len(ok) - len(texty),
        "truncated": sum(q.get("stop_reason") in TRUNCATED for q in ok),
        "ttfb_ms": med(q["ttfb_ms"] for q in ok),
        "ttft_ms": med(q["ttft_ms"] for q in texty),
        "total_ms": med(q["total_ms"] for q in ok),
        "event_gap_p50_ms": med(q["gap_p50_ms"] for q in texty),
        "event_gap_p90_ms": med(q["gap_p90_ms"] for q in texty),
        "chars_per_text_event": med(int(q["text_chars"]) / text_events[q["req_id"]]
                                    for q in texty if text_events.get(q["req_id"])),
        "body_bytes_per_char": med(int(q["n_bytes"]) / int(q["text_chars"]) for q in texty),
        "text_chars_per_s": med(int(q["text_chars"]) / max((float(q["total_ms"]) - float(q["ttft_ms"])) / 1000, 1e-3)
                                for q in texty if q["ttft_ms"] not in ("", "None")),
        "output_tokens": med(q["output_tokens"] for q in ok),
    }
    drx = sdir / "drx_requests.csv"
    if drx.exists():
        d = list(csv.DictReader(open(drx, encoding="utf-8")))
        for k in ("added_ttft_ms", "delay_mean_ms", "delay_p95_ms", "delayed_pkt_pct", "energy_j"):
            row[f"drx_{k}"] = med(x[k] for x in d)
    return row


def plot(rows, out):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    panels = [("ttft_ms", "TTFT (ms)"), ("event_gap_p50_ms", "event gap p50 (ms)"),
              ("body_bytes_per_char", "body bytes per answer char"), ("chars_per_text_event", "chars per text event"),
              ("drx_delay_mean_ms", "DRX: mean added DL delay (ms)"), ("drx_added_ttft_ms", "DRX: added TTFT (ms)")]
    panels = [p for p in panels if any(r.get(p[0]) is not None for r in rows)]
    fig, axes = plt.subplots(len(panels) // 2 + len(panels) % 2, 2, figsize=(13, 3.0 * ((len(panels) + 1) // 2)),
                             facecolor="#fcfcfb", squeeze=False)
    labels = [r["model"] for r in rows]
    for ax, (key, title) in zip(axes.flat, panels):
        vals = [r.get(key) or 0 for r in rows]
        ax.bar(range(len(rows)), vals, color=[PROVIDER_COLOR.get(r["provider"], "#8a8984") for r in rows],
               width=0.7, edgecolor="#fcfcfb", linewidth=2)
        for i, v in enumerate(vals):
            ax.text(i, v, f"{v:.0f}" if v >= 10 else f"{v:.1f}", ha="center", va="bottom", fontsize=7, color="#52514e")
        ax.set_title(title, loc="left", fontsize=10)
        ax.set_xticks(range(len(rows)))
        ax.set_xticklabels(labels, rotation=25, ha="right", fontsize=8)
        ax.set_facecolor("#fcfcfb")
        ax.grid(True, axis="y", color="#e6e5e1", linewidth=0.6)
        ax.set_axisbelow(True)
        for s in ("top", "right"):
            ax.spines[s].set_visible(False)
    for ax in list(axes.flat)[len(panels):]:
        ax.axis("off")
    handles = [plt.Rectangle((0, 0), 1, 1, color=c) for c in PROVIDER_COLOR.values()]
    fig.legend(handles, ["Anthropic", "OpenAI", "Google"], loc="upper right", ncol=3, frameon=False, fontsize=9)
    fig.tight_layout(rect=(0, 0, 1, 0.97))
    fig.savefig(out, dpi=120, facecolor="#fcfcfb")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("sessions", nargs="+")
    ap.add_argument("--out", required=True, help="output path prefix, e.g. reports/batch1")
    args = ap.parse_args()
    rows = [session_row(Path(s)) for s in args.sessions if (Path(s) / "requests.csv").exists()]
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out.with_suffix(".csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(dict.fromkeys(k for r in rows for k in r)))
        w.writeheader()
        w.writerows(rows)
    cols = ["model", "ok", "no_text", "ttfb_ms", "ttft_ms", "event_gap_p50_ms", "chars_per_text_event",
            "body_bytes_per_char", "text_chars_per_s", "drx_added_ttft_ms", "drx_delay_mean_ms", "drx_delayed_pkt_pct"]
    print("  ".join(f"{c[:14]:>14}" for c in cols))
    for r in rows:
        print("  ".join(f"{str(r.get(c) if r.get(c) is not None else '-')[:14]:>14}" for c in cols))
    plot(rows, out.with_suffix(".png"))
    print(f"\nwritten: {out.with_suffix('.csv')}, {out.with_suffix('.png')}")


if __name__ == "__main__":
    main()
