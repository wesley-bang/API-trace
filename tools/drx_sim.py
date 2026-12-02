"""Trace-driven LTE C-DRX / RRC simulation over recorded sessions.

    python tools/drx_sim.py captures/<session> [more sessions ...] [--params p.json] [--scope llm|all] [--plot]

Replays the captured packet timeline (packets.csv from inspect_session.py)
through a simplified UE radio state machine and reports, per session and per
request: time in each state, radio-on time, an energy estimate, RRC
promotions, and the extra latency DRX/IDLE adds to downlink packets (and so
to TTFT and to each streamed chunk).

Model (per-UE, relative-timer approximation commonly used in trace-driven
studies, e.g. Huang et al., MobiSys 2012):
  ACTIVE     continuous reception for `inactivity_ms` after the last packet
  DRX        short cycles, then long cycles; the receiver is on for
             `on_duration_ms` per cycle; a downlink packet waits for the next
             on-duration, an uplink packet waits `sr_delay_ms`
  IDLE       after `rrc_release_s` without data; a downlink packet waits for
             the next paging occasion, then a `promotion_ms` RRC setup
             (an uplink packet starts the promotion immediately)
Limitations: on-durations are placed relative to the last activity instead of
SFN-aligned offsets, and delayed packets do not feed back into TCP timing.

ALL DEFAULT VALUES ARE ILLUSTRATIVE. Replace them with the operator's
drx-Config / RRC timers (e.g. from modem logs) via --params.
"""

import argparse
import csv
import json
import math
from collections import defaultdict
from pathlib import Path

import numpy as np

DEFAULTS = {
    "inactivity_ms": 100,      # drx-InactivityTimer
    "short_cycle_ms": 40,      # shortDRX-Cycle (0 = no short DRX)
    "short_cycle_count": 2,    # drxShortCycleTimer, in short cycles
    "long_cycle_ms": 320,      # longDRX-Cycle
    "on_duration_ms": 10,      # drx-onDurationTimer
    "rrc_release_s": 10.0,     # network RRC inactivity timer -> IDLE
    "paging_cycle_ms": 1280,   # IDLE DRX (paging) cycle
    "paging_on_ms": 10,        # receiver-on time per paging occasion
    "promotion_ms": 260,       # IDLE -> CONNECTED setup delay
    "sr_delay_ms": 0,          # uplink wait while in DRX (scheduling request)
    # radio power above deep-sleep baseline, mW (rough order of magnitude)
    "p_active_mw": 1000, "p_drx_on_mw": 1000, "p_promotion_mw": 1200, "p_idle_on_mw": 600,
}
STATES = ("ACTIVE", "DRX", "PROMOTION", "IDLE")


class UE:
    def __init__(self, p):
        self.p = {k: v / 1000.0 if k.endswith("_ms") else v for k, v in p.items()}  # ms -> s
        self.mode, self.last, self.idle_since, self.cursor = "idle", None, 0.0, 0.0
        self.segments = []  # (t0, t1, state, ref) ; ref = last-activity time for DRX segments
        self.promotions = 0

    def _add(self, t0, t1, state, ref=None):
        if t1 > t0:
            self.segments.append((t0, t1, state, ref))

    def advance(self, t):
        """Account for the time from cursor to t with no new activity."""
        p = self.p
        if t <= self.cursor:
            return
        if self.mode == "conn":
            a_end, drx_end = self.last + p["inactivity_ms"], self.last + p["rrc_release_s"]
            self._add(self.cursor, min(t, a_end), "ACTIVE")
            self._add(max(self.cursor, a_end), min(t, drx_end), "DRX", self.last)
            if t > drx_end:
                self.mode, self.idle_since = "idle", drx_end
                self._add(max(self.cursor, drx_end), t, "IDLE", self.idle_since)
        else:
            self._add(self.cursor, t, "IDLE", self.idle_since)
        self.cursor = t

    def _drx_windows(self, ref, upto):
        """On-duration windows (start, end) of the DRX period that started after activity at ref."""
        p = self.p
        base = ref + p["inactivity_ms"]
        n_short = int(p["short_cycle_count"]) if p["short_cycle_ms"] > 0 else 0
        for k in range(n_short):
            s = base + k * p["short_cycle_ms"]
            if s > upto:
                return
            yield s, s + p["on_duration_ms"]
        s = base + n_short * p["short_cycle_ms"]
        while s <= upto:
            yield s, s + p["on_duration_ms"]
            s += p["long_cycle_ms"]

    def _next_on(self, t):
        for s, e in self._drx_windows(self.last, t + self.p["long_cycle_ms"] + 1):
            if s <= t < e:
                return t
            if s > t:
                return s
        return t

    def packet(self, t, down):
        """Feed one packet at capture time t; return its delivery time."""
        p = self.p
        if t < self.cursor:  # arrived while a promotion / DRX wait was already in progress
            d = self.cursor
            self.last = max(self.last or d, d)
            return d
        self.advance(t)
        if self.mode == "idle":
            start = t
            if down:  # wait for the next paging occasion
                k = math.ceil((t - self.idle_since) / p["paging_cycle_ms"] - 1e-12)
                start = self.idle_since + k * p["paging_cycle_ms"]
                self._add(t, start, "IDLE", self.idle_since)
            d = start + p["promotion_ms"]
            self._add(start, d, "PROMOTION")
            self.mode, self.promotions = "conn", self.promotions + 1
        elif t - self.last <= p["inactivity_ms"]:
            d = t
        else:
            d = self._next_on(t) if down else t + p["sr_delay_ms"]
            self._add(t, d, "DRX", self.last)
        self.last, self.cursor = d, max(self.cursor, d)
        return d

    def on_time(self, t0, t1):
        """Per-state (total, receiver-on) seconds within [t0, t1)."""
        p = self.p
        tot, on = defaultdict(float), defaultdict(float)
        for a, b, st, ref in self.segments:
            a, b = max(a, t0), min(b, t1)
            if b <= a:
                continue
            tot[st] += b - a
            if st in ("ACTIVE", "PROMOTION"):
                on[st] += b - a
            elif st == "DRX":
                for s, e in self._drx_windows(ref, b):
                    on[st] += max(0.0, min(e, b) - max(s, a))
        # paging occasions while idle (ref = when that idle period began)
        for a, b, st, ref in self.segments:
            if st != "IDLE":
                continue
            a, b = max(a, t0), min(b, t1)
            k = math.ceil((a - ref) / p["paging_cycle_ms"]) if b > a else 0
            s = ref + k * p["paging_cycle_ms"]
            while b > a and s < b:
                on["IDLE"] += max(0.0, min(s + p["paging_on_ms"], b) - max(s, a))
                s += p["paging_cycle_ms"]
        return tot, on

    def energy_j(self, on):
        p = self.p
        return (on["ACTIVE"] * p["p_active_mw"] + on["DRX"] * p["p_drx_on_mw"]
                + on["PROMOTION"] * p["p_promotion_mw"] + on["IDLE"] * p["p_idle_on_mw"]) / 1000.0


def session_label(sdir):
    try:
        with open(sdir / "api_trace.jsonl", encoding="utf-8") as f:
            meta = json.loads(f.readline())
        return f"{meta.get('provider')}/{meta.get('model')}"
    except (OSError, ValueError):
        return sdir.name


def simulate(sdir, params, scope):
    rows = list(csv.DictReader(open(sdir / "packets.csv", encoding="utf-8")))
    reqs = list(csv.DictReader(open(sdir / "requests.csv", encoding="utf-8"))) if (sdir / "requests.csv").exists() else []
    if scope == "llm":
        rows = [r for r in rows if r["llm_flow"] == "True"]
    if not rows:
        return None
    t_zero = int(rows[0]["t_wall_ns"]) - int(float(rows[0]["t_s"]) * 1e9)
    sec = lambda ns: (int(ns) - t_zero) / 1e9

    ue = UE(params)
    pk = []
    for r in rows:
        t = float(r["t_s"])
        down = r["dir"] == "down"
        d = ue.packet(t, down)
        pk.append((t, down, int(r["payload"]), r["flow_req"], d - t))
    end = pk[-1][0] + params["rrc_release_s"] + 1.0  # include the full tail
    ue.advance(end)

    out_req = []
    starts = sorted(sec(q["t_start_wall_ns"]) for q in reqs if q["t_start_wall_ns"])
    for q in reqs:
        if not q["t_start_wall_ns"] or not q["t_end_wall_ns"]:
            continue
        a, b = sec(q["t_start_wall_ns"]), sec(q["t_end_wall_ns"])
        nxt = next((s for s in starts if s > a), end)  # attribute the tail up to the next request
        dl = [x for x in pk if x[1] and x[2] > 0 and x[3] == q["req_id"] and a <= x[0] <= b + 0.5]
        delays = np.array([x[4] for x in dl]) * 1000
        ttft = float(q["ttft_ms"]) / 1000 if q.get("ttft_ms") not in ("", None) else None
        first_text_pkt = None
        if ttft is not None:
            cands = [x for x in dl if x[0] <= a + ttft + 1e-6]
            first_text_pkt = cands[-1] if cands else None
        tot, on = ue.on_time(a, nxt)
        out_req.append({
            "req_id": q["req_id"], "stream_s": round(b - a, 3), "window_s": round(nxt - a, 3),
            "dl_pkts": len(dl),
            "added_ttfb_ms": round(delays[0], 1) if len(delays) else None,
            "added_ttft_ms": round(first_text_pkt[4] * 1000, 1) if first_text_pkt else None,
            "delay_mean_ms": round(float(delays.mean()), 2) if len(delays) else None,
            "delay_p95_ms": round(float(np.percentile(delays, 95)), 2) if len(delays) else None,
            "delayed_pkt_pct": round(100 * float((delays > 0.5).mean()), 1) if len(delays) else None,
            **{f"{s.lower()}_s": round(tot[s], 3) for s in STATES},
            "radio_on_s": round(sum(on.values()), 3), "energy_j": round(ue.energy_j(on), 3),
        })

    tot, on = ue.on_time(0.0, end)
    summary = {
        "session": sdir.name, "label": session_label(sdir), "scope": scope, "packets": len(pk),
        "requests": len(out_req), "promotions": ue.promotions, "span_s": round(end, 2),
        **{f"{s.lower()}_s": round(tot[s], 2) for s in STATES},
        "radio_on_s": round(sum(on.values()), 2), "energy_j": round(ue.energy_j(on), 2),
    }
    for k in ("added_ttft_ms", "delay_mean_ms", "delay_p95_ms", "delayed_pkt_pct"):
        vals = [r[k] for r in out_req if r[k] is not None]
        summary[f"req_{k}_avg"] = round(float(np.mean(vals)), 2) if vals else None
    for k in ("energy_j", "stream_s"):
        vals = [r[k] for r in out_req]
        summary[f"req_{k}_avg"] = round(float(np.mean(vals)), 3) if vals else None
    return summary, out_req, ue, pk


def plot(sdir, ue, pk, title):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    colors = {"ACTIVE": "#2a78d6", "DRX": "#1baf7a", "PROMOTION": "#eb6834", "IDLE": "#d9d8d3"}
    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(13, 4.8), sharex=True, facecolor="#fcfcfb",
                                   gridspec_kw={"height_ratios": [1, 2]})
    for a, b, st, _ in ue.segments:
        ax1.broken_barh([(a, b - a)], (0, 1), color=colors[st], linewidth=0)
    for st, c in colors.items():
        ax1.bar(0, 0, color=c, label=st)
    ax1.set_yticks([])
    ax1.legend(loc="lower right", bbox_to_anchor=(1.0, 1.0), ncol=4, frameon=False, fontsize=8)
    ax1.set_title(f"Simulated radio state - {title}", loc="left", fontsize=11)
    dl = [(t, dly * 1000) for t, down, pay, _, dly in pk if down and pay > 0]
    if dl:
        x, y = zip(*dl)
        ax2.vlines(x, 0, y, color="#2a78d6", linewidth=1)
        ax2.plot(x, y, "o", color="#2a78d6", markersize=2.5)
    ax2.set_ylabel("added DL delay (ms)")
    ax2.set_xlabel("time since capture start (s)")
    for ax in (ax1, ax2):
        ax.set_facecolor("#fcfcfb")
        for s in ("top", "right"):
            ax.spines[s].set_visible(False)
    ax2.grid(True, color="#e6e5e1", linewidth=0.6)
    fig.tight_layout()
    fig.savefig(sdir / "drx_timeline.png", dpi=120, facecolor="#fcfcfb")
    plt.close(fig)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("sessions", nargs="+")
    ap.add_argument("--params", help="JSON file overriding any of the default parameters")
    ap.add_argument("--scope", choices=["llm", "all"], default="llm",
                    help="llm = only the LLM API flow (default); all = every captured packet")
    ap.add_argument("--plot", action="store_true", help="write drx_timeline.png per session")
    ap.add_argument("--out", help="write the cross-session summary CSV here")
    args = ap.parse_args()

    params = dict(DEFAULTS)
    if args.params:
        params.update(json.loads(Path(args.params).read_text(encoding="utf-8-sig")))
    print("parameters (illustrative unless you passed --params):")
    print("  " + ", ".join(f"{k}={v}" for k, v in params.items()))

    summaries = []
    for s in args.sessions:
        sdir = Path(s)
        if not (sdir / "packets.csv").exists():
            print(f"skip {sdir.name}: no packets.csv (run inspect_session.py first)")
            continue
        res = simulate(sdir, params, args.scope)
        if res is None:
            print(f"skip {sdir.name}: no packets in scope")
            continue
        summary, per_req, ue, pk = res
        summaries.append(summary)
        if per_req:
            with open(sdir / "drx_requests.csv", "w", newline="", encoding="utf-8") as f:
                w = csv.DictWriter(f, fieldnames=list(per_req[0]))
                w.writeheader()
                w.writerows(per_req)
        if args.plot:
            plot(sdir, ue, pk, summary["label"])

    if not summaries:
        return
    print(f"\n{'session':<44}{'label':<30}{'req':>4}{'promo':>6}{'+TTFT':>8}{'+delay':>8}"
          f"{'p95':>7}{'dly%':>6}{'E/req J':>9}{'stream s':>9}")
    for s in summaries:
        f = lambda v, nd=1: "-" if v is None else f"{v:.{nd}f}"
        print(f"{s['session'][:43]:<44}{s['label'][:29]:<30}{s['requests']:>4}{s['promotions']:>6}"
              f"{f(s['req_added_ttft_ms_avg']):>8}{f(s['req_delay_mean_ms_avg']):>8}{f(s['req_delay_p95_ms_avg']):>7}"
              f"{f(s['req_delayed_pkt_pct_avg'], 0):>6}{f(s['req_energy_j_avg'], 2):>9}{f(s['req_stream_s_avg'], 2):>9}")
    print("\n+TTFT / +delay / p95: extra ms added by DRX/IDLE (avg over requests); dly%: share of DL "
          "packets that had to wait; E/req: radio energy per request incl. its tail (J, illustrative power)")
    if args.out:
        with open(args.out, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(summaries[0]))
            w.writeheader()
            w.writerows(summaries)
        print(f"summary: {args.out}")


if __name__ == "__main__":
    main()
