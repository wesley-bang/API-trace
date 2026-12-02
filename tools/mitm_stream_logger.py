"""mitmproxy addon: per-chunk timing log for streaming HTTP responses.

Records the same JSONL schema as llm_stream_client.py, so inspect_session.py
can read either. Streaming responses are passed through chunk by chunk (no
buffering), and every chunk's arrival time and size is logged. WebSocket
messages are logged too (some chat web UIs stream over WebSockets).

    mitmdump -s tools/mitm_stream_logger.py \
        --set trace_out=captures/<session>/mitm_trace.jsonl \
        --set trace_hosts=openai.com,anthropic.com,googleapis.com

Options:
  trace_out        output JSONL path
  trace_hosts      comma-separated host substrings to log (empty = all)
  trace_stream     "sse" (event-stream / ndjson only) or "all" (every response)
  trace_save_body  also store chunk payloads as text (for offline SSE parsing)

Note: conn.client_addr/server_addr are the proxy->server upstream socket,
which is the flow to look for in a packet capture taken on this machine.
"""

import json
import os
import time

from mitmproxy import ctx, http

STREAM_TYPES = ("text/event-stream", "application/x-ndjson", "application/json-seq",
                "application/stream+json")


class StreamLogger:
    def __init__(self):
        self.f = None
        self.state = {}  # flow.id -> dict(seq, t0_ns, n_bytes, ...)

    def load(self, loader):
        loader.add_option("trace_out", str, "mitm_trace.jsonl", "Output JSONL path")
        loader.add_option("trace_hosts", str, "", "Comma-separated host substrings (empty = all)")
        loader.add_option("trace_stream", str, "sse", 'Which responses to stream: "sse" or "all"')
        loader.add_option("trace_save_body", bool, False, "Store chunk payloads as text")

    def configure(self, updated):
        if "trace_out" in updated or self.f is None:
            if self.f:
                self.f.close()
            path = ctx.options.trace_out
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
            self.f = open(path, "a", encoding="utf-8")
            self._write({"type": "session_start", "source": "mitmproxy", "t_wall_ns": time.time_ns(),
                         "trace_hosts": ctx.options.trace_hosts})

    def done(self):
        if self.f:
            self._write({"type": "session_end", "t_wall_ns": time.time_ns()})
            self.f.close()

    def _write(self, rec):
        self.f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        self.f.flush()

    def _match(self, flow):
        hosts = [h.strip() for h in ctx.options.trace_hosts.split(",") if h.strip()]
        return not hosts or any(h in flow.request.pretty_host for h in hosts)

    @staticmethod
    def _rid(flow):
        return "m" + flow.id[:8]

    def requestheaders(self, flow: http.HTTPFlow):
        if not self._match(flow):
            return
        t = time.time_ns()
        self.state[flow.id] = {"seq": 0, "t0": t, "n_bytes": 0, "ttfb_ms": None}
        self._write({"type": "request_start", "req_id": self._rid(flow), "t_wall_ns": t,
                     "method": flow.request.method, "url": flow.request.pretty_url.split("?")[0],
                     "client": list(flow.client_conn.peername or [])})

    def responseheaders(self, flow: http.HTTPFlow):
        st = self.state.get(flow.id)
        if st is None:
            return
        t = time.time_ns()
        ctype = flow.response.headers.get("content-type", "")
        streaming = ctx.options.trace_stream == "all" or any(s in ctype for s in STREAM_TYPES)
        sc = flow.server_conn
        conn = {
            "http_version": flow.response.http_version,
            "client_addr": list(sc.sockname) if sc.sockname else None,
            "server_addr": list(sc.peername) if sc.peername else None,
            "tls_version": sc.tls_version,
            "alpn": sc.alpn.decode() if sc.alpn else None,
        }
        self._write({"type": "response_headers", "req_id": self._rid(flow), "t_wall_ns": t,
                     "t_rel_ms": round((t - st["t0"]) / 1e6, 3), "status": flow.response.status_code,
                     "conn": conn, "streamed": streaming,
                     "headers": {"content-type": ctype,
                                 "transfer-encoding": flow.response.headers.get("transfer-encoding", "")}})
        if streaming:
            flow.response.stream = self._make_stream_cb(flow)

    def _make_stream_cb(self, flow):
        rid = self._rid(flow)
        st = self.state[flow.id]

        def cb(data: bytes) -> bytes:
            if not data:  # end of message
                return data
            t = time.time_ns()
            st["seq"] += 1
            st["n_bytes"] += len(data)
            rel = round((t - st["t0"]) / 1e6, 3)
            if st["ttfb_ms"] is None:
                st["ttfb_ms"] = rel
            rec = {"type": "chunk", "req_id": rid, "seq": st["seq"], "t_wall_ns": t,
                   "t_rel_ms": rel, "nbytes": len(data)}
            if ctx.options.trace_save_body:
                rec["data"] = data.decode("utf-8", "replace")
            self._write(rec)
            return data

        return cb

    def response(self, flow: http.HTTPFlow):
        self._end(flow, None)

    def error(self, flow: http.HTTPFlow):
        self._end(flow, str(flow.error) if flow.error else "error")

    def _end(self, flow, err):
        st = self.state.pop(flow.id, None)
        if st is None:
            return
        t = time.time_ns()
        self._write({"type": "request_end", "req_id": self._rid(flow), "t_wall_ns": t,
                     "status": flow.response.status_code if flow.response else None, "error": err,
                     "n_chunks": st["seq"], "n_bytes": st["n_bytes"], "ttfb_ms": st["ttfb_ms"],
                     "total_ms": round((t - st["t0"]) / 1e6, 3)})

    def websocket_message(self, flow: http.HTTPFlow):
        if not self._match(flow):
            return
        msg = flow.websocket.messages[-1]
        rec = {"type": "ws_message", "req_id": self._rid(flow), "t_wall_ns": time.time_ns(),
               "from_client": msg.from_client, "nbytes": len(msg.content), "is_text": msg.is_text}
        if ctx.options.trace_save_body and msg.is_text:
            rec["data"] = msg.text
        self._write(rec)


addons = [StreamLogger()]
