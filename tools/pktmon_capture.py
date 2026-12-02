"""Packet capture via Windows' built-in pktmon (no Wireshark/Npcap needed).

Must run from an elevated (Administrator) shell.

    python tools/pktmon_capture.py start --out-dir captures/x [--ports 443 53] [--all-traffic]
    python tools/pktmon_capture.py stop  --out-dir captures/x

Captures at NIC level only (--comp nics) so each packet is logged once per
adapter instead of once per stack component. On stop, the ETL log is
converted to traffic.pcapng (open in Wireshark; load sslkeys.log to decrypt).

pktmon filters are global: start replaces any existing filters, stop removes them.
"""

import argparse
import ctypes
import json
import socket
import subprocess
import sys
import time
from pathlib import Path


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def pktmon(*args, check=True):
    r = subprocess.run(["pktmon", *args], capture_output=True, text=True, errors="replace")
    if check and r.returncode != 0:
        raise RuntimeError(f"pktmon {' '.join(args)} failed ({r.returncode}):\n{r.stdout}{r.stderr}")
    return r.stdout


def local_ips():
    ips = set()
    for fam in (socket.AF_INET, socket.AF_INET6):
        try:
            for ai in socket.getaddrinfo(socket.gethostname(), None, fam):
                ips.add(ai[4][0].split("%")[0])
        except socket.gaierror:
            pass
    return sorted(ips)


def start(out_dir, ports=(443, 53), ips=(), all_traffic=False, pkt_size=0, file_size_mb=2048):
    if not is_admin():
        raise PermissionError("pktmon needs an elevated (Run as Administrator) shell")
    out = Path(out_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)
    etl = out / "traffic.etl"

    pktmon("stop", check=False)  # in case a previous capture is still running
    pktmon("filter", "remove", check=False)
    filters = []
    if not all_traffic:
        # Filters are OR'ed; one port or IP each. No -t, so TCP and UDP (QUIC) both match.
        for p in ports:
            pktmon("filter", "add", f"trace-port-{p}", "-p", str(p))
            filters.append(f"port {p}")
        for ip in ips:
            pktmon("filter", "add", f"trace-ip-{ip}", "-i", ip)
            filters.append(f"ip {ip}")
    (out / "pktmon_components.txt").write_text(pktmon("list", check=False), encoding="utf-8")
    pktmon("start", "--capture", "--comp", "nics", "--pkt-size", str(pkt_size),
           "--file-name", str(etl), "--file-size", str(file_size_mb))
    info = {
        "backend": "pktmon", "t_start_wall_ns": time.time_ns(), "filters": filters or ["(none: all traffic)"],
        "pkt_size": pkt_size, "host": socket.gethostname(), "local_ips": local_ips(),
    }
    (out / "capture_info.json").write_text(json.dumps(info, indent=2), encoding="utf-8")
    return info


def stop(out_dir):
    out = Path(out_dir).resolve()
    etl, pcap = out / "traffic.etl", out / "traffic.pcapng"
    try:
        pktmon("stop")
    finally:
        pktmon("filter", "remove", check=False)
    conv = pktmon("etl2pcap", str(etl), "--out", str(pcap))
    info_path = out / "capture_info.json"
    info = json.loads(info_path.read_text(encoding="utf-8")) if info_path.exists() else {}
    info["t_stop_wall_ns"] = time.time_ns()
    info["etl2pcap"] = conv.strip().splitlines()[-3:]
    info_path.write_text(json.dumps(info, indent=2), encoding="utf-8")
    return pcap


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=["start", "stop", "status"])
    ap.add_argument("--out-dir", default=".")
    ap.add_argument("--ports", type=int, nargs="*", default=[443, 53])
    ap.add_argument("--ips", nargs="*", default=[], help="also capture all traffic to/from these IPs/CIDRs")
    ap.add_argument("--all-traffic", action="store_true", help="no filters (everything on every NIC)")
    ap.add_argument("--pkt-size", type=int, default=0, help="bytes per packet to keep (0 = full)")
    args = ap.parse_args()

    if args.action == "status":
        print(pktmon("status", check=False))
    elif args.action == "start":
        info = start(args.out_dir, args.ports, args.ips, args.all_traffic, args.pkt_size)
        print(f"capture started -> {Path(args.out_dir).resolve()}  filters={info['filters']}")
    else:
        print(f"pcap written: {stop(args.out_dir)}")


if __name__ == "__main__":
    try:
        main()
    except (PermissionError, RuntimeError) as e:
        sys.exit(str(e))
