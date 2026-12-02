"""Background-traffic check: which processes are using the network right now?

Captures N seconds of idle traffic with dumpcap (no API calls), maps every
packet to its owning process via the TCP/UDP connection tables, and prints a
per-process summary. The temporary capture is deleted afterwards.

    python tools/noise_check.py [--seconds 15]

Run it right before a recording, with the apps you intend to keep open.
"""

import argparse
import ipaddress
import json
import shutil
import subprocess
import sys
import tempfile
import time
from collections import defaultdict
from pathlib import Path

import dumpcap_capture
from inspect_session import load_packets

SNAPSHOT_PS = r"""
$t = Get-NetTCPConnection -ErrorAction SilentlyContinue | Select-Object LocalPort,RemoteAddress,OwningProcess
$u = Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Select-Object LocalPort,OwningProcess
$p = Get-Process | Select-Object Id,ProcessName
$s = Get-CimInstance Win32_Service -Filter "State='Running'" -ErrorAction SilentlyContinue | Select-Object ProcessId,Name
@{tcp=@($t);udp=@($u);proc=@($p);svc=@($s)} | ConvertTo-Json -Depth 3 -Compress
"""


def snapshot():
    """{(proto, local_port): process label}"""
    r = subprocess.run(["powershell", "-NoProfile", "-Command", SNAPSHOT_PS], capture_output=True)
    data = json.loads(dumpcap_capture._decode(r.stdout))
    names = {p["Id"]: p["ProcessName"] for p in data["proc"] if p}
    svcs = defaultdict(list)
    for s in data.get("svc") or []:
        if s and s.get("ProcessId"):
            svcs[s["ProcessId"]].append(s["Name"])

    def label(pid):
        name = names.get(pid, f"pid {pid}")
        if name == "svchost" and svcs.get(pid):
            name += f" ({','.join(sorted(svcs[pid])[:3])})"
        return name

    ports = {}
    for c in data["tcp"]:
        if c:
            ports[(6, c["LocalPort"])] = label(c["OwningProcess"])
    for c in data["udp"]:
        if c:
            ports[(17, c["LocalPort"])] = label(c["OwningProcess"])
    return ports


def is_lan_broadcast(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_multicast or ip == "255.255.255.255" or ip.endswith(".255")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seconds", type=float, default=15)
    ap.add_argument("--iface", action="append", help="interface (default: default-route adapter)")
    args = ap.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    if not dumpcap_capture.available():
        sys.exit("dumpcap / Npcap not installed")

    tmp = Path(tempfile.mkdtemp(prefix="noise_"))
    try:
        ports = snapshot()
        cap = dumpcap_capture.DumpcapCapture(tmp, all_traffic=True, ifaces=args.iface)
        info = cap.start()
        print(f"capturing {args.seconds:.0f}s of background traffic on "
              f"[{', '.join(i['name'] for i in info['interfaces'])}] ... do not use the network now")
        time.sleep(args.seconds)
        pcap = cap.stop()
        ports.update(snapshot())  # catch connections opened during the capture
        local_ips = set(info["local_ips"])
        _, pkts = load_packets(pcap)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    stats = defaultdict(lambda: {"pkts": 0, "bytes": 0, "web": 0, "remotes": set()})
    for p in pkts:
        _, _, wirelen, proto, src, sport, dst, dport = p[:8]
        if src in local_ips:
            local_port, remote = sport, dst
        elif dst in local_ips:
            local_port, remote = dport, src
        else:
            local_port, remote = (sport, dst) if (proto, sport) in ports else (dport, src)
        if is_lan_broadcast(dst):
            who = "(LAN broadcast/multicast)"
        else:
            who = ports.get((proto, local_port), "(unknown: connection already closed)")
        s = stats[who]
        s["pkts"] += 1
        s["bytes"] += wirelen
        s["remotes"].add(remote)
        if 443 in (sport, dport) or 53 in (sport, dport):
            s["web"] += 1

    dur = max(args.seconds, 1e-9)
    total = sum(s["pkts"] for s in stats.values())
    web = sum(s["web"] for s in stats.values())
    print(f"\n{total} packets in {args.seconds:.0f}s ({total / dur:.1f} pkt/s); "
          f"port 443/53 (what record.py captures): {web} packets ({web / dur:.1f} pkt/s)\n")
    if stats:
        print(f"  {'process':<46}{'pkts':>7}{'pkt/s':>7}{'KB':>9}{'443/53':>8}{'remotes':>8}")
        for who, s in sorted(stats.items(), key=lambda kv: -kv[1]["pkts"]):
            print(f"  {who[:45]:<46}{s['pkts']:>7}{s['pkts'] / dur:>7.1f}{s['bytes'] / 1024:>9.1f}"
                  f"{s['web']:>8}{len(s['remotes']):>8}")
    rate = web / dur
    verdict = "quiet" if rate < 1 else "some background traffic" if rate < 10 else "busy"
    print(f"\nverdict (port 443/53 rate, rough guide): {verdict}  "
          f"[<1 pkt/s quiet, 1-10 some, >10 busy]")


if __name__ == "__main__":
    main()
