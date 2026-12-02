"""Instrumented LLM streaming client.

Sends streaming requests to an LLM API and records, for every request, the
arrival time and size of each raw network chunk and each parsed SSE event.
The connection 5-tuple and wall-clock timestamps are logged so the API trace
can be aligned with a packet capture of the same session.

Raw HTTP (httpx) is used on purpose instead of vendor SDKs: SDKs hide the
chunk boundaries and read timing that this trace exists to measure.

Output (in --out-dir):
  api_trace.jsonl   one JSON record per line (session/request/chunk/sse/end)
  sslkeys.log       TLS key log (NSS format) for decrypting the pcap in Wireshark
"""

import argparse
import json
import os
import platform
import ssl
import sys
import time
import uuid
from datetime import datetime
from pathlib import Path

import certifi
import httpx

PROJECT_ROOT = Path(__file__).resolve().parent.parent

PROVIDERS = {
    # name: (default base url, API key env var candidates, wire format)
    "openai": ("https://api.openai.com/v1", ("OPENAI_API_KEY",), "openai"),
    "anthropic": ("https://api.anthropic.com", ("ANTHROPIC_API_KEY",), "anthropic"),
    "gemini": ("https://generativelanguage.googleapis.com", ("GEMINI_API_KEY", "GOOGLE_API_KEY"), "gemini"),
    # OpenAI-compatible local mock server (tools/mock_llm_server.py)
    "mock": ("http://127.0.0.1:8000/v1", (), "openai"),
}

# Billing guards: every request is capped, and a run refuses to send more than
# --max-requests requests unless raised explicitly.
DEFAULT_MAX_TOKENS = 4096
DEFAULT_MAX_REQUESTS = 30
BUDGET_FILE = PROJECT_ROOT / "budget.json"


def usage_tokens(usage):
    """(input, output) tokens from any provider's usage object; output includes thinking."""
    u = usage or {}
    if "completion_tokens" in u or "prompt_tokens" in u:  # OpenAI
        return u.get("prompt_tokens") or 0, u.get("completion_tokens") or 0
    if "output_tokens" in u or "input_tokens" in u:  # Anthropic
        inp = sum(u.get(k) or 0 for k in ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"))
        return inp, u.get("output_tokens") or 0
    if "promptTokenCount" in u or "candidatesTokenCount" in u:  # Gemini
        return u.get("promptTokenCount") or 0, (u.get("candidatesTokenCount") or 0) + (u.get("thoughtsTokenCount") or 0)
    return None


class Budget:
    """Global output-token cap shared by all runs, enforced via a usage ledger.

    budget.json: {"max_output_tokens": 500000, "ledger": "captures/usage_ledger.jsonl"}
    """

    def __init__(self):
        cfg = json.loads(BUDGET_FILE.read_text(encoding="utf-8")) if BUDGET_FILE.exists() else {}
        self.cap = cfg.get("max_output_tokens")
        self.ledger = PROJECT_ROOT / cfg.get("ledger", "captures/usage_ledger.jsonl")

    def used(self):
        if not self.ledger.exists():
            return 0
        with self.ledger.open(encoding="utf-8") as f:
            return sum(json.loads(l)["output_tokens"] for l in f if l.strip())

    def remaining(self):
        return None if self.cap is None else self.cap - self.used()

    def record(self, provider, model, summary, per_request_cap, session):
        tokens = usage_tokens(summary.get("usage"))
        estimated = tokens is None and (summary.get("text_chars") or summary.get("reasoning_chars"))
        inp, out = tokens if tokens else (0, per_request_cap if estimated else 0)  # no usage: assume worst case
        self.ledger.parent.mkdir(parents=True, exist_ok=True)
        with self.ledger.open("a", encoding="utf-8") as f:
            f.write(json.dumps({"t": datetime.now().isoformat(timespec="seconds"), "provider": provider,
                                "model": model, "session": session, "req_id": summary["req_id"],
                                "input_tokens": inp, "output_tokens": out, "estimated": bool(estimated)}) + "\n")


def load_env(path=PROJECT_ROOT / ".env"):
    """Load KEY=VALUE lines from .env into os.environ (existing variables win)."""
    path = Path(path)
    if not path.exists():
        return []
    loaded = []
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.removeprefix("export ").partition("=")
        key, val = key.strip(), val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in "'\"":
            val = val[1:-1]
        if key and key not in os.environ:
            os.environ[key] = val
            loaded.append(key)
    return loaded


def resolve_key(provider, override_env=None):
    """Return (env var name, key) for a provider, or (None, None)."""
    names = (override_env,) if override_env else PROVIDERS[provider][1]
    for name in names:
        if os.environ.get(name):
            return name, os.environ[name]
    return (names[0] if names else None), None

# Response headers worth keeping for server-side timing / routing analysis.
KEEP_HEADERS = {
    "content-type", "transfer-encoding", "content-encoding", "server", "date",
    "x-request-id", "request-id", "cf-ray", "alt-svc", "via",
    "openai-processing-ms", "openai-model", "anthropic-organization-id",
    "x-envoy-upstream-service-time", "server-timing",
}


def now():
    """(wall-clock ns for pcap alignment, monotonic ns for intervals)."""
    return time.time_ns(), time.perf_counter_ns()


class SSEParser:
    """Incremental Server-Sent Events parser over raw bytes."""

    def __init__(self):
        self.buf = b""
        self.event = None
        self.data = []

    def feed(self, chunk):
        self.buf += chunk
        events = []
        while True:
            i = self.buf.find(b"\n")
            if i < 0:
                break
            line = self.buf[:i].rstrip(b"\r")
            self.buf = self.buf[i + 1:]
            if not line:
                if self.data or self.event:
                    events.append((self.event or "message", "\n".join(self.data)))
                self.event, self.data = None, []
            elif line.startswith(b":"):
                continue  # comment / keep-alive
            else:
                field, _, value = line.partition(b":")
                if value.startswith(b" "):
                    value = value[1:]
                if field == b"event":
                    self.event = value.decode("utf-8", "replace")
                elif field == b"data":
                    self.data.append(value.decode("utf-8", "replace"))
        return events


# ---------------------------------------------------------------- providers

def deep_merge(dst, src):
    """Merge src into dst, recursing into dicts so e.g. generationConfig keeps maxOutputTokens."""
    for k, v in src.items():
        if isinstance(v, dict) and isinstance(dst.get(k), dict):
            deep_merge(dst[k], v)
        else:
            dst[k] = v
    return dst


def build_request(fmt, base_url, model, api_key, history, max_tokens, extra_body):
    """Return (url, headers, json_body) for one streaming request.

    history: list of (role, text) with role in {"user", "assistant"}.
    """
    base = base_url.rstrip("/")
    headers = {"accept": "text/event-stream", "accept-encoding": "identity"}
    if fmt == "openai":
        url = f"{base}/chat/completions"
        if api_key:
            headers["authorization"] = f"Bearer {api_key}"
        body = {
            "model": model,
            "messages": [{"role": r, "content": t} for r, t in history],
            "stream": True,
            "stream_options": {"include_usage": True},
        }
        if max_tokens:
            body["max_completion_tokens"] = max_tokens
    elif fmt == "anthropic":
        max_tokens = max_tokens or DEFAULT_MAX_TOKENS  # required field for Anthropic
        url = f"{base}/v1/messages"
        headers["x-api-key"] = api_key or ""
        headers["anthropic-version"] = "2023-06-01"
        body = {
            "model": model,
            "max_tokens": max_tokens,
            "stream": True,
            "messages": [{"role": r, "content": t} for r, t in history],
        }
    elif fmt == "gemini":
        url = f"{base}/v1beta/models/{model}:streamGenerateContent?alt=sse"
        headers["x-goog-api-key"] = api_key or ""
        body = {
            "contents": [
                {"role": "model" if r == "assistant" else "user", "parts": [{"text": t}]}
                for r, t in history
            ],
        }
        if max_tokens:
            body["generationConfig"] = {"maxOutputTokens": max_tokens}
    else:
        raise ValueError(fmt)
    if extra_body:
        deep_merge(body, extra_body)
    return url, headers, body


def interpret_event(fmt, data):
    """Classify one SSE event.

    Returns dict with: kind (text|reasoning|meta|done|error), text, usage, stop,
    model (the resolved model version, when the event carries it).
    """
    out = {"kind": "meta", "text": "", "usage": None, "stop": None, "model": None}
    if fmt == "openai" and data.strip() == "[DONE]":
        out["kind"] = "done"
        return out
    try:
        obj = json.loads(data)
    except (json.JSONDecodeError, ValueError):
        return out

    if fmt == "openai":
        if "error" in obj:
            out["kind"] = "error"
            return out
        if obj.get("usage"):
            out["usage"] = obj["usage"]
        out["model"] = obj.get("model")
        for ch in obj.get("choices") or []:
            delta = ch.get("delta") or {}
            if delta.get("content"):
                out["kind"], out["text"] = "text", out["text"] + delta["content"]
            elif delta.get("reasoning_content") or delta.get("reasoning"):
                out["kind"] = "reasoning"
                out["text"] += delta.get("reasoning_content") or delta.get("reasoning")
            if ch.get("finish_reason"):
                out["stop"] = ch["finish_reason"]
    elif fmt == "anthropic":
        t = obj.get("type")
        if t == "content_block_delta":
            d = obj.get("delta") or {}
            if d.get("type") == "text_delta":
                out["kind"], out["text"] = "text", d.get("text", "")
            elif d.get("type") == "thinking_delta":
                out["kind"], out["text"] = "reasoning", d.get("thinking", "")
        elif t == "message_start":
            out["usage"] = (obj.get("message") or {}).get("usage")
            out["model"] = (obj.get("message") or {}).get("model")
        elif t == "message_delta":
            out["usage"] = obj.get("usage")
            out["stop"] = (obj.get("delta") or {}).get("stop_reason")
        elif t == "message_stop":
            out["kind"] = "done"
        elif t == "error":
            out["kind"] = "error"
    elif fmt == "gemini":
        if "error" in obj:
            out["kind"] = "error"
            return out
        if obj.get("usageMetadata"):
            out["usage"] = obj["usageMetadata"]
        out["model"] = obj.get("modelVersion")
        for cand in obj.get("candidates") or []:
            for part in (cand.get("content") or {}).get("parts") or []:
                if "text" in part:
                    out["kind"] = "reasoning" if part.get("thought") else "text"
                    out["text"] += part["text"]
            if cand.get("finishReason"):
                out["stop"] = cand["finishReason"]
    return out


# ---------------------------------------------------------------- recording

class TraceWriter:
    def __init__(self, path):
        self.f = open(path, "a", encoding="utf-8")

    def write(self, rec):
        self.f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    def close(self):
        self.f.close()


def connection_info(resp):
    info = {"http_version": resp.http_version}
    stream = resp.extensions.get("network_stream")
    if stream is None:
        return info
    for key in ("client_addr", "server_addr"):
        try:
            addr = stream.get_extra_info(key)
            if addr:
                info[key] = [addr[0], addr[1]]
        except Exception:
            pass
    try:
        sslobj = stream.get_extra_info("ssl_object")
        if sslobj is not None:
            info["tls_version"] = sslobj.version()
            info["alpn"] = sslobj.selected_alpn_protocol()
            info["cipher"] = (sslobj.cipher() or [None])[0]
    except Exception:
        pass
    return info


def make_client(args, keylog_path):
    ctx = ssl.create_default_context(cafile=certifi.where())
    if args.ca_cert:
        ctx.load_verify_locations(cafile=args.ca_cert)
    if keylog_path:
        ctx.keylog_filename = str(keylog_path)
    limits = httpx.Limits(max_keepalive_connections=1, max_connections=1)
    return httpx.Client(
        verify=ctx,
        http2=args.http2,
        proxy=args.proxy,
        trust_env=False,  # never pick up a proxy from env silently
        limits=limits,
        timeout=httpx.Timeout(connect=15.0, read=args.read_timeout, write=30.0, pool=30.0),
    )


def run_request(client, tw, args, fmt, base_url, api_key, history, req_idx):
    req_id = f"r{req_idx:04d}"
    url, headers, body = build_request(
        fmt, base_url, args.model, api_key, history, args.max_tokens, args.extra_body)
    w0, p0 = now()
    rel = lambda p: round((p - p0) / 1e6, 3)  # ms since request start
    tw.write({
        "type": "request_start", "req_id": req_id, "t_wall_ns": w0,
        "provider": args.provider, "model": args.model, "url": url.split("?")[0],
        "prompt_chars": len(history[-1][1]), "turns": len(history),
    })

    summary = {
        "type": "request_end", "req_id": req_id, "status": None, "error": None,
        "n_chunks": 0, "n_bytes": 0, "n_events": 0, "text_chars": 0,
        "reasoning_chars": 0, "ttfb_ms": None, "ttft_ms": None, "usage": {},
        "stop_reason": None,
    }
    text_parts = []
    parser = SSEParser()
    try:
        with client.stream("POST", url, headers=headers, json=body) as resp:
            wh, ph = now()
            conn = connection_info(resp)
            summary["status"] = resp.status_code
            tw.write({
                "type": "response_headers", "req_id": req_id, "t_wall_ns": wh,
                "t_rel_ms": rel(ph), "status": resp.status_code, "conn": conn,
                "headers": {k: v for k, v in resp.headers.items() if k.lower() in KEEP_HEADERS},
            })
            if resp.status_code != 200:
                err = resp.read()[:2000].decode("utf-8", "replace")
                summary["error"] = f"HTTP {resp.status_code}: {err}"
            else:
                seq = 0
                for raw in resp.iter_raw():
                    wc, pc = now()
                    seq += 1
                    summary["n_chunks"] += 1
                    summary["n_bytes"] += len(raw)
                    if summary["ttfb_ms"] is None:
                        summary["ttfb_ms"] = rel(pc)
                    tw.write({
                        "type": "chunk", "req_id": req_id, "seq": seq,
                        "t_wall_ns": wc, "t_rel_ms": rel(pc), "nbytes": len(raw),
                    })
                    for ev_name, data in parser.feed(raw):
                        ev = interpret_event(fmt, data)
                        summary["n_events"] += 1
                        rec = {
                            "type": "sse", "req_id": req_id, "chunk_seq": seq,
                            "t_wall_ns": wc, "t_rel_ms": rel(pc), "event": ev_name,
                            "kind": ev["kind"], "data_len": len(data),
                            "n_chars": len(ev["text"]),
                        }
                        if ev["text"] and not args.no_text:
                            rec["text"] = ev["text"]
                        tw.write(rec)
                        if ev["kind"] == "text":
                            text_parts.append(ev["text"])
                            summary["text_chars"] += len(ev["text"])
                            if summary["ttft_ms"] is None and ev["text"]:  # empty parts are not a first token
                                summary["ttft_ms"] = rel(pc)
                        elif ev["kind"] == "reasoning":
                            summary["reasoning_chars"] += len(ev["text"])
                        elif ev["kind"] == "error":
                            summary["error"] = data[:2000]
                        if ev["usage"]:
                            summary["usage"].update(ev["usage"])
                        if ev["stop"]:
                            summary["stop_reason"] = ev["stop"]
                        if ev["model"]:
                            summary["model_resolved"] = ev["model"]
    except Exception as e:  # network errors are data here, not fatal
        summary["error"] = f"{type(e).__name__}: {e}"

    we, pe = now()
    summary["t_wall_ns"] = we
    summary["total_ms"] = rel(pe)
    tw.write(summary)
    return summary, "".join(text_parts)


def json_arg(value):
    if value.startswith("@"):
        value = Path(value[1:]).read_text(encoding="utf-8-sig")
    return json.loads(value)


def load_prompts(args):
    prompts = list(args.prompt or [])
    if args.prompt_file:
        for line in Path(args.prompt_file).read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                prompts.append(line.replace("\\n", "\n"))
    if not prompts:
        sys.exit("no prompts: use --prompt or --prompt-file")
    return prompts


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--provider", choices=sorted(PROVIDERS), required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--base-url", help="override API base URL (e.g. OpenAI-compatible server)")
    ap.add_argument("--api-key-env", help="env var holding the API key (default per provider)")
    ap.add_argument("--prompt", action="append", help="prompt text (repeatable)")
    ap.add_argument("--prompt-file", help="text file, one prompt per line (# comments, \\n escapes)")
    ap.add_argument("--repeat", type=int, default=1, help="run the prompt list N times")
    ap.add_argument("--interval", type=float, default=5.0,
                    help="idle seconds between requests (lets radio timers expire)")
    ap.add_argument("--multi-turn", action="store_true",
                    help="keep conversation history across prompts (like a chat app)")
    ap.add_argument("--new-conn", action="store_true",
                    help="open a fresh TCP/TLS connection for every request (default: keep-alive)")
    ap.add_argument("--http2", action="store_true", help="negotiate HTTP/2 (default HTTP/1.1 like the SDKs)")
    ap.add_argument("--max-tokens", type=int, default=DEFAULT_MAX_TOKENS,
                    help=f"per-request output cap, incl. thinking (default {DEFAULT_MAX_TOKENS}; "
                         "0 = send no limit, except Anthropic which requires one)")
    ap.add_argument("--max-requests", type=int, default=DEFAULT_MAX_REQUESTS,
                    help=f"refuse runs with more requests than this (default {DEFAULT_MAX_REQUESTS})")
    ap.add_argument("--extra-body", type=json_arg, default=None,
                    help="JSON merged into the request body: inline, or @path/to/file.json "
                         "(use a file from Windows PowerShell 5.1, which strips quotes from native args)")
    ap.add_argument("--proxy", help="e.g. http://127.0.0.1:8080 (mitmproxy)")
    ap.add_argument("--ca-cert", help="extra CA bundle (e.g. ~/.mitmproxy/mitmproxy-ca-cert.pem)")
    ap.add_argument("--read-timeout", type=float, default=300.0)
    ap.add_argument("--no-text", action="store_true", help="do not store generated text, only sizes")
    ap.add_argument("--no-keylog", action="store_true")
    ap.add_argument("--out-dir", help="session directory (default captures/<timestamp>_<provider>)")
    ap.add_argument("--label", default="", help="free-form note stored in session metadata")
    args = ap.parse_args()

    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")

    load_env()
    default_base, _, fmt = PROVIDERS[args.provider]
    base_url = args.base_url or default_base
    key_env, api_key = resolve_key(args.provider, args.api_key_env)
    if key_env and not api_key:
        sys.exit(f"API key not found: set {key_env} in the environment or in .env")

    prompts = load_prompts(args)
    jobs = [pr for _ in range(args.repeat) for pr in prompts]
    if len(jobs) > args.max_requests:
        sys.exit(f"refusing to send {len(jobs)} requests (limit {args.max_requests}); "
                 f"raise --max-requests if this is intended")
    per_req = args.max_tokens or (DEFAULT_MAX_TOKENS if fmt == "anthropic" else None)
    print(f"plan: {len(jobs)} request(s) -> {args.provider}/{args.model}, "
          f"max output tokens per request: {per_req or 'none'}", flush=True)
    budget = Budget() if args.provider != "mock" else None
    if budget and budget.cap is not None:
        if per_req is None:
            sys.exit("budget.json is active: a --max-tokens limit is required")
        rem, worst = budget.remaining(), len(jobs) * per_req
        print(f"budget: {budget.cap - rem}/{budget.cap} output tokens used so far; "
              f"this run worst case {worst}", flush=True)
        if worst > rem:
            sys.exit(f"refusing: worst case {worst} exceeds remaining budget {rem} (raise it in budget.json)")

    out_dir = Path(args.out_dir) if args.out_dir else (
        PROJECT_ROOT / "captures" / f"{datetime.now():%Y%m%d_%H%M%S}_{args.provider}")
    out_dir.mkdir(parents=True, exist_ok=True)
    keylog = None if args.no_keylog else out_dir / "sslkeys.log"
    tw = TraceWriter(out_dir / "api_trace.jsonl")

    w, p = now()
    tw.write({
        "type": "session_start", "session_id": uuid.uuid4().hex[:12], "t_wall_ns": w,
        "t_perf_ns": p, "host": platform.node(), "platform": platform.platform(),
        "python": platform.python_version(), "httpx": httpx.__version__,
        "provider": args.provider, "model": args.model, "base_url": base_url,
        "http2": args.http2, "new_conn": args.new_conn, "multi_turn": args.multi_turn,
        "interval_s": args.interval, "repeat": args.repeat, "n_prompts": len(prompts),
        "proxy": args.proxy, "max_tokens": args.max_tokens, "extra_body": args.extra_body,
        "label": args.label,
    })

    client = None if args.new_conn else make_client(args, keylog)
    history = []
    try:
        for i, prompt in enumerate(jobs, 1):
            if not args.multi_turn:
                history = []
            history.append(("user", prompt))
            c = make_client(args, keylog) if args.new_conn else client
            try:
                s, text = run_request(c, tw, args, fmt, base_url, api_key, history, i)
            finally:
                if args.new_conn:
                    c.close()
            if args.multi_turn:
                history.append(("assistant", text or "(empty)"))
            tw.f.flush()
            if budget:
                budget.record(args.provider, s.get("model_resolved") or args.model, s, per_req or 0, out_dir.name)
            ms = lambda v: "-" if v is None else f"{v}ms"
            tok = usage_tokens(s["usage"])
            print(f"[{i}/{len(jobs)}] status={s['status']} ttfb={ms(s['ttfb_ms'])} "
                  f"ttft={ms(s['ttft_ms'])} total={ms(s['total_ms'])} chunks={s['n_chunks']} "
                  f"bytes={s['n_bytes']} chars={s['text_chars']} out_tok={tok[1] if tok else '-'}"
                  + (f"  ERROR {s['error'][:200]}" if s["error"] else ""), flush=True)
            if budget and budget.cap is not None and i < len(jobs) and budget.remaining() < per_req:
                print("budget nearly exhausted: stopping this run early", flush=True)
                break
            if i < len(jobs) and args.interval > 0:
                time.sleep(args.interval)
    finally:
        if client:
            client.close()
        w, _ = now()
        tw.write({"type": "session_end", "t_wall_ns": w})
        tw.close()
    print(f"trace written to {out_dir}")


if __name__ == "__main__":
    main()
