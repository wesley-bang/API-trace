"""Packet capture via Wireshark's dumpcap (Npcap driver). Used by record.py.

Unlike pktmon, this needs no admin rights when Npcap was installed without
"Restrict Npcap driver's access to Administrators only", and it can capture
loopback traffic (\\Device\\NPF_Loopback), e.g. a local mock server.

    python tools/dumpcap_capture.py      # list interfaces and the default one

By default the interface that carries the default route is captured.
"""

import json
import os
import shutil
import signal
import socket
import subprocess
import time
from pathlib import Path

WIRESHARK_DIR = Path(r"C:\Program Files\Wireshark")
LOOPBACK = r"\Device\NPF_Loopback"


def find_tool(name):
    p = shutil.which(name)
    if p:
        return p
    c = WIRESHARK_DIR / f"{name}.exe"
    return str(c) if c.exists() else None


def available():
    npcap = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "Npcap"
    return find_tool("dumpcap") is not None and npcap.exists()


def _decode(b):
    for enc in ("utf-8", "mbcs"):
        try:
            return b.decode(enc)
        except (UnicodeDecodeError, LookupError):
            pass
    return b.decode("utf-8", "replace")


def list_interfaces():
    """[(number, device, friendly_name)] as reported by dumpcap -D."""
    out = _decode(subprocess.run([find_tool("dumpcap"), "-D"], capture_output=True).stdout)
    res = []
    for line in out.splitlines():
        num, _, rest = line.strip().partition(". ")
        if not num.isdigit():
            continue
        dev, _, name = rest.partition(" (")
        res.append((int(num), dev.strip(), name.rstrip(")").strip()))
    return res


def default_route_device():
    """NPF device of the adapter Windows would use to reach the internet."""
    ps = ("$r = Find-NetRoute -RemoteIPAddress 8.8.8.8 | Select-Object -First 1; "
          "(Get-NetAdapter -InterfaceIndex $r.InterfaceIndex).InterfaceGuid")
    r = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True)
    guid = r.stdout.strip()
    return rf"\Device\NPF_{guid}" if guid.startswith("{") else None


def resolve_interfaces(wanted=(), loopback=False):
    ifaces = list_interfaces()
    devs = []
    for w in wanted or []:
        hit = next((d for n, d, name in ifaces
                    if w == str(n) or w.lower() == d.lower() or w.lower() in name.lower()), None)
        if hit is None:
            raise RuntimeError(f"no capture interface matches {w!r}; run tools/dumpcap_capture.py to list them")
        devs.append(hit)
    if not devs:
        d = default_route_device()
        if d is None or d.lower() not in (x[1].lower() for x in ifaces):
            raise RuntimeError("could not determine the default-route interface; pass --iface")
        devs.append(d)
    if loopback and LOOPBACK not in devs:
        devs.append(LOOPBACK)
    names = {d.lower(): name for _, d, name in ifaces}
    return [(d, names.get(d.lower(), "")) for d in devs]


class DumpcapCapture:
    def __init__(self, out_dir, ports=(443, 53), all_traffic=False, ifaces=(), loopback=False):
        self.out = Path(out_dir).resolve()
        self.ports, self.all_traffic = list(ports), all_traffic
        self.ifaces = resolve_interfaces(ifaces, loopback)
        self.proc = None

    def start(self):
        self.out.mkdir(parents=True, exist_ok=True)
        bpf = None if self.all_traffic else " or ".join(f"port {p}" for p in self.ports)
        cmd = [find_tool("dumpcap"), "-q", "-w", str(self.out / "traffic.pcapng")]
        if bpf:
            cmd += ["-f", bpf]  # before any -i: applies to all interfaces
        for dev, _ in self.ifaces:
            cmd += ["-i", dev, "--time-stamp-type", "host_hiprec"]  # system-clock synced, like time.time_ns()
        self.log = open(self.out / "dumpcap.log", "wb")
        self.proc = subprocess.Popen(cmd, stdout=self.log, stderr=subprocess.STDOUT,
                                     creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
        time.sleep(1.5)
        if self.proc.poll() is not None:
            self.log.close()
            msg = _decode((self.out / "dumpcap.log").read_bytes()).strip()
            raise RuntimeError(f"dumpcap exited: {msg}")
        info = {"backend": "dumpcap", "t_start_wall_ns": time.time_ns(),
                "filters": [bpf or "(none: all traffic)"],
                "interfaces": [{"device": d, "name": n} for d, n in self.ifaces],
                "host": socket.gethostname(), "local_ips": _local_ips(), "cmd": cmd}
        (self.out / "capture_info.json").write_text(json.dumps(info, indent=2, ensure_ascii=False), encoding="utf-8")
        return info

    def stop(self):
        if self.proc and self.proc.poll() is None:
            # Ctrl+Break lets dumpcap flush and close the pcapng cleanly
            os.kill(self.proc.pid, signal.CTRL_BREAK_EVENT)
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.terminate()
                self.proc.wait(timeout=5)
        self.log.close()
        info_path = self.out / "capture_info.json"
        info = json.loads(info_path.read_text(encoding="utf-8"))
        info["t_stop_wall_ns"] = time.time_ns()
        info["dumpcap_log"] = _decode((self.out / "dumpcap.log").read_bytes()).strip().splitlines()[-3:]
        info_path.write_text(json.dumps(info, indent=2, ensure_ascii=False), encoding="utf-8")
        return self.out / "traffic.pcapng"


def _local_ips():
    ips = set()
    for fam in (socket.AF_INET, socket.AF_INET6):
        try:
            for ai in socket.getaddrinfo(socket.gethostname(), None, fam):
                ips.add(ai[4][0].split("%")[0])
        except socket.gaierror:
            pass
    return sorted(ips)


def inject_keys(session_dir):
    """Embed every sslkeys*.log into traffic_with_keys.pcapng (Wireshark decrypts it on open)."""
    sdir = Path(session_dir)
    editcap, pcap = find_tool("editcap"), sdir / "traffic.pcapng"
    keys = sorted(k for k in sdir.glob("sslkeys*.log") if k.stat().st_size > 0)
    if not (editcap and pcap.exists() and keys):
        return None
    out = sdir / "traffic_with_keys.pcapng"
    cmd = [editcap]
    for k in keys:
        cmd += ["--inject-secrets", f"tls,{k}"]
    r = subprocess.run(cmd + [str(pcap), str(out)], capture_output=True)
    return out if r.returncode == 0 else None


if __name__ == "__main__":
    if not available():
        raise SystemExit("dumpcap / Npcap not found")
    default = default_route_device()
    for n, d, name in list_interfaces():
        mark = "  <- default route" if default and d.lower() == default.lower() else ""
        print(f"{n:>3}. {name or '-':<40} {d}{mark}")
