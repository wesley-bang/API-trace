"""Estimate how late the answer stream reached the app after a long silence, from the backlog it arrived with.

    python tools/wake_backlog.py --wired captures/<e2 sessions...> --cell captures/<e2c sessions...> [--out backlog.csv]

When a phone's radio has been released to RRC_IDLE, the first downlink data waits in the network for paging
and connection setup, while the server keeps streaming. Once the phone is reachable the queued data arrives
at once, so the app receives more bytes right after the silence than the model's normal streaming rate
allows.

Per request, the resume point is the chunk after the longest gap in the response (the first chunk when the
model is silent before answering, a later chunk when it answers at once and then thinks silently, as Claude
does). silence_s is the longest stretch without any captured packet (all flows) before that chunk.
backlog_s = (chunks arriving within WINDOW_S after the resume chunk - rate * WINDOW_S) / rate, where rate is
the model's median chunk rate after the resume point on the wired runs. Chunks are counted, not bytes: the
resume chunk can carry a large blob (Claude sends a ~10 KB thinking signature there), so it is left out.
A bulk send by the server itself looks the same, so compare cellular against wired requests with the same
silence.
"""

import argparse
import csv
import json
import statistics as st
from pathlib import Path

WINDOW_S = 0.3


def load(sdir):
    rec = [json.loads(l) for l in open(sdir / "api_trace.jsonl", encoding="utf-8")]
    meta = rec[0]
    pk = sorted(int(p["t_wall_ns"]) for p in csv.DictReader(open(sdir / "packets.csv", encoding="utf-8")))
    reqs = []
    for e in (r for r in rec if r["type"] == "request_end"):
        rid = e["req_id"]
        ch = [r for r in rec if r["type"] == "chunk" and r["req_id"] == rid]
        if len(ch) < 3:
            continue
        t0 = next(r["t_wall_ns"] for r in rec if r["type"] == "request_start" and r["req_id"] == rid)
        times = [t0] + [c["t_wall_ns"] for c in ch]
        k = max(range(1, len(times)), key=lambda i: times[i] - times[i - 1])  # index into times; chunk k-1
        a, b = times[k - 1], times[k]
        ts = [a] + [t for t in pk if a < t < b - 2_000_000] + [b]  # packets of the resumed chunk itself excluded
        after = ch[k - 1:]
        reqs.append({
            "model": meta["model"], "req": rid, "resume_chunk": k, "resume_s": (b - t0) / 1e9,
            "silence_s": max(y - x for x, y in zip(ts, ts[1:])) / 1e9,
            "t": [(c["t_wall_ns"] - b) / 1e9 for c in after], "b": [c["nbytes"] for c in after],
        })
    return reqs


def steady_rate(r):
    """Chunks/s after the first WINDOW_S of the resumed stream."""
    tail = [t for t in r["t"] if t > WINDOW_S]
    if len(tail) < 3 or tail[-1] - WINDOW_S < 0.5:
        return None
    return len(tail) / (tail[-1] - WINDOW_S)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--wired", nargs="+", required=True)
    ap.add_argument("--cell", nargs="+", required=True)
    ap.add_argument("--out")
    args = ap.parse_args()

    wired = [r for s in args.wired for r in load(Path(s))]
    cell = [r for s in args.cell for r in load(Path(s))]
    rate = {m: st.median(v for v in (steady_rate(r) for r in wired if r["model"] == m) if v)
            for m in {r["model"] for r in wired}}
    rows = []
    for net, rs in (("wired", wired), ("cell", cell)):
        for r in rs:
            R = rate[r["model"]]
            early = sum(1 for t in r["t"][1:] if t <= WINDOW_S)
            rows.append({"net": net, "model": r["model"], "req": r["req"], "resume_chunk": r["resume_chunk"],
                         "resume_s": round(r["resume_s"], 2), "silence_s": round(r["silence_s"], 2),
                         "backlog_s": round(max(0.0, (early - R * WINDOW_S) / R), 3)})

    print(f"backlog_s = extra stream (in seconds of the model's normal rate) arriving within {WINDOW_S} s after the longest silence")
    print(f"{'group':34}{'n':>4}{'p50':>8}{'p90':>8}{'max':>8}{'  share > 0.3 s':>16}")
    for net in ("wired", "cell"):
        for name, f in (("silence < 10 s", lambda s: s < 10), ("silence >= 10 s", lambda s: s >= 10)):
            v = sorted(x["backlog_s"] for x in rows if x["net"] == net and f(x["silence_s"]))
            if v:
                print(f"{net + ', ' + name:34}{len(v):>4}{st.median(v):>8.2f}{v[int(0.9 * len(v))]:>8.2f}{v[-1]:>8.2f}"
                      f"{sum(x > 0.3 for x in v) / len(v):>16.0%}")
    if args.out:
        with open(args.out, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)
        print(f"written: {args.out}")


if __name__ == "__main__":
    main()
