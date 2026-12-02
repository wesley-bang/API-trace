"""OpenAI-compatible mock streaming server with controllable token pacing.

Use it to (a) test the recording pipeline without API keys and (b) replay
synthetic output patterns (token rate, chunking, jitter, thinking pause) when
studying how the downlink traffic shape interacts with DRX timers.

Run it on ANOTHER machine (or a cloud VM) if the traffic must cross the real
network / cellular link; loopback traffic is invisible to NIC-level capture.

    python mock_llm_server.py --host 0.0.0.0 --port 8000 --rate 40

Per-request overrides via the request body, e.g. from the client:
    --extra-body '{"mock": {"rate": 10, "tokens": 300, "chunk_tokens": 3}}'
"""

import argparse
import json
import random
import socket
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

WORDS = ("the radio stays connected while tokens keep arriving so the "
         "inactivity timer restarts after every packet and the device "
         "never reaches the long drx cycle until the stream ends").split()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "mock-llm/1.0"

    def log_message(self, fmt, *a):
        print(f"[{self.log_date_time_string()}] {self.client_address[0]}:{self.client_address[1]} {fmt % a}")

    def _chunk(self, payload):
        self.wfile.write(f"{len(payload):X}\r\n".encode() + payload + b"\r\n")
        self.wfile.flush()

    def do_POST(self):
        if not self.path.rstrip("/").endswith("/chat/completions"):
            self.send_error(404)
            return
        length = int(self.headers.get("content-length", 0))
        try:
            req = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            self.send_error(400)
            return
        cfg = dict(self.server.defaults)
        cfg.update(req.get("mock") or {})
        if req.get("max_completion_tokens") or req.get("max_tokens"):
            cfg["tokens"] = min(cfg["tokens"], req.get("max_completion_tokens") or req["max_tokens"])

        self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.send_header("cache-control", "no-cache")
        self.send_header("transfer-encoding", "chunked")
        self.end_headers()

        rid = f"chatcmpl-mock{int(time.time() * 1000)}"
        model = req.get("model", "mock")

        def event(delta=None, finish=None, usage=None):
            obj = {"id": rid, "object": "chat.completion.chunk", "created": int(time.time()),
                   "model": model, "choices": []}
            if delta is not None or finish:
                obj["choices"] = [{"index": 0, "delta": delta or {}, "finish_reason": finish}]
            if usage:
                obj["usage"] = usage
            return f"data: {json.dumps(obj)}\n\n".encode()

        try:
            self._chunk(event({"role": "assistant", "content": ""}))
            time.sleep(cfg["ttft"])
            n, k, i = cfg["tokens"], max(1, cfg["chunk_tokens"]), 0
            period = k / cfg["rate"]
            while i < n:
                words = [WORDS[(i + j) % len(WORDS)] for j in range(min(k, n - i))]
                self._chunk(event({"content": " " + " ".join(words)}))
                i += len(words)
                if cfg["pause_at"] and i >= cfg["pause_at"] > i - len(words):
                    time.sleep(cfg["pause_s"])  # emulate a tool call / thinking stall
                time.sleep(max(0.0, random.gauss(period, period * cfg["jitter"])))
            self._chunk(event(finish="stop"))
            self._chunk(event(usage={"prompt_tokens": 0, "completion_tokens": n, "total_tokens": n}))
            self._chunk(b"data: [DONE]\n\n")
            self._chunk(b"")  # terminating zero-length chunk
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--tokens", type=int, default=200, help="tokens per response")
    ap.add_argument("--rate", type=float, default=40.0, help="tokens per second")
    ap.add_argument("--chunk-tokens", type=int, default=1, help="tokens per SSE event")
    ap.add_argument("--jitter", type=float, default=0.2, help="stddev of the gap, as a fraction of it")
    ap.add_argument("--ttft", type=float, default=0.4, help="seconds before the first token")
    ap.add_argument("--pause-at", type=int, default=0, help="insert a stall after this many tokens (0=off)")
    ap.add_argument("--pause-s", type=float, default=0.0, help="stall length in seconds")
    args = ap.parse_args()

    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    srv.defaults = {k: getattr(args, k) for k in
                    ("tokens", "rate", "chunk_tokens", "jitter", "ttft", "pause_at", "pause_s")}
    print(f"mock LLM server on http://{args.host}:{args.port}/v1/chat/completions  defaults={srv.defaults}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
