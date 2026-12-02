"""Record one session: packet capture + traffic source + quick inspection.

Everything lands in captures/<timestamp>_<name>/.

Modes
  (default)  run tools/llm_stream_client.py with every argument after `--`
  --manual   capture until you press Enter (browser chat UI, phone, any app)
  --mitm     additionally run mitmdump + stream logger on --mitm-port during the
             session; in client mode the client is routed through it automatically

Capture backends (--backend)
  dumpcap    Wireshark + Npcap; no admin needed, supports loopback (default if installed)
  pktmon     Windows built-in; needs an elevated shell

Examples:
  python record.py --name opus_base -- --provider anthropic --model claude-opus-5-5 --prompt-file prompts/sample_prompts.txt
  python record.py --name web_chat --manual
  python record.py --name app_mitm --manual --mitm --mitm-hosts chatgpt.com,claude.ai
"""

import argparse
import json
import os
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "tools"))
import dumpcap_capture  # noqa: E402
import pktmon_capture  # noqa: E402

MITM_CA = Path.home() / ".mitmproxy" / "mitmproxy-ca-cert.pem"


class PktmonBackend:
    def __init__(self, session, ports, all_traffic):
        self.session, self.ports, self.all_traffic = session, ports, all_traffic

    def start(self):
        return pktmon_capture.start(self.session, self.ports, all_traffic=self.all_traffic)

    def stop(self):
        return pktmon_capture.stop(self.session)


def make_capture(args, session):
    backend = args.backend
    if backend == "auto":
        backend = "dumpcap" if dumpcap_capture.available() else "pktmon"
    if backend == "dumpcap":
        if not dumpcap_capture.available():
            raise RuntimeError("dumpcap/Npcap not installed (install Wireshark with Npcap, or use --backend pktmon)")
        return backend, dumpcap_capture.DumpcapCapture(session, args.ports, args.all_traffic, args.iface, args.loopback)
    if args.iface or args.loopback:
        print("note: --iface/--loopback only apply to the dumpcap backend; pktmon captures all NICs")
    if not pktmon_capture.is_admin():
        raise PermissionError("pktmon needs an elevated (Run as Administrator) shell; "
                              "install Wireshark+Npcap for non-admin capture, or use --no-capture")
    return backend, PktmonBackend(session, args.ports, args.all_traffic)


def main():
    sys.stdout.reconfigure(line_buffering=True)  # keep our lines ordered with child output
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--name", default="session")
    ap.add_argument("--manual", action="store_true", help="no client; stop capture on Enter")
    ap.add_argument("--no-capture", action="store_true", help="record only the API trace")
    ap.add_argument("--backend", choices=["auto", "dumpcap", "pktmon"], default="auto")
    ap.add_argument("--iface", action="append", help="dumpcap interface (number / name substring); repeatable. "
                                                     "Default: the default-route adapter")
    ap.add_argument("--loopback", action="store_true", help="dumpcap: also capture 127.0.0.1 traffic")
    ap.add_argument("--all-traffic", action="store_true", help="capture all ports, not just --ports")
    ap.add_argument("--ports", type=int, nargs="*", default=[443, 53])
    ap.add_argument("--pre-idle", type=float, default=3.0, help="idle seconds captured before traffic")
    ap.add_argument("--post-idle", type=float, default=10.0, help="idle seconds captured after traffic")
    ap.add_argument("--mitm", action="store_true", help="run mitmdump with the stream logger")
    ap.add_argument("--mitm-port", type=int, default=8080)
    ap.add_argument("--mitm-hosts", default="", help="comma-separated host substrings for the logger")
    ap.add_argument("--note", default="", help="free-form note (network type, location, phone, ...)")
    ap.add_argument("--no-inspect", action="store_true")
    args, client_args = ap.parse_known_args()
    if client_args and client_args[0] == "--":
        client_args = client_args[1:]
    if not args.manual and not client_args:
        ap.error("client mode needs client arguments after `--` (or use --manual)")

    session = ROOT / "captures" / f"{datetime.now():%Y%m%d_%H%M%S}_{args.name}"
    backend, cap = (None, None) if args.no_capture else make_capture(args, session)
    session.mkdir(parents=True)
    meta = {"name": args.name, "mode": "manual" if args.manual else "client", "mitm": args.mitm,
            "capture": backend, "client_args": client_args, "note": args.note,
            "t_start_wall_ns": time.time_ns()}
    print(f"session: {session}")

    mitm = None
    capturing = False
    try:
        if cap:
            info = cap.start()
            capturing = True
            where = ", ".join(i["name"] or i["device"] for i in info.get("interfaces", [])) or "all NICs"
            print(f"{backend} capture started on [{where}], filters={info['filters']}")

        if args.mitm:
            env = dict(os.environ, MITMPROXY_SSLKEYLOGFILE=str(session / "sslkeys_mitm.log"))
            mitm = subprocess.Popen(
                ["mitmdump", "-q", "--listen-port", str(args.mitm_port),
                 "-s", str(ROOT / "tools" / "mitm_stream_logger.py"),
                 "--set", f"trace_out={session / 'mitm_trace.jsonl'}",
                 "--set", f"trace_hosts={args.mitm_hosts}"], env=env)
            time.sleep(2.0)
            if mitm.poll() is not None:
                raise RuntimeError("mitmdump exited immediately (port in use?)")
            print(f"mitmdump listening on 127.0.0.1:{args.mitm_port}")

        time.sleep(args.pre_idle)
        meta["t_traffic_start_wall_ns"] = time.time_ns()
        if args.manual:
            input(">>> recording. Generate traffic now, press Enter to stop ... ")
        else:
            cmd = [sys.executable, str(ROOT / "tools" / "llm_stream_client.py"),
                   "--out-dir", str(session), *client_args]
            if args.mitm and "--proxy" not in client_args:
                cmd += ["--proxy", f"http://127.0.0.1:{args.mitm_port}", "--ca-cert", str(MITM_CA)]
            meta["client_rc"] = subprocess.run(cmd).returncode
        meta["t_traffic_end_wall_ns"] = time.time_ns()
        time.sleep(args.post_idle)
    except KeyboardInterrupt:
        print("interrupted, stopping ...")
    finally:
        if mitm is not None:
            mitm.terminate()
            mitm.wait(timeout=10)
        if capturing:
            print(f"pcap written: {cap.stop()}")
            keyed = dumpcap_capture.inject_keys(session)
            if keyed:
                print(f"decryptable copy (TLS keys embedded, open in Wireshark): {keyed}")
        meta["t_end_wall_ns"] = time.time_ns()
        (session / "session.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")

    if not args.no_inspect:
        subprocess.run([sys.executable, str(ROOT / "tools" / "inspect_session.py"), str(session)])


if __name__ == "__main__":
    try:
        main()
    except (PermissionError, RuntimeError) as e:
        sys.exit(f"error: {e}")
