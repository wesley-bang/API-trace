"""Check API keys and list usable model IDs.

Uses only each provider's model-list endpoint: no tokens are generated and
nothing is billed. Keys (and key fragments in error messages) are never printed.

    python tools/check_keys.py                # openai, anthropic, gemini
    python tools/check_keys.py gemini --all   # unfiltered list
"""

import argparse
import re
import sys

import httpx

from llm_stream_client import PROVIDERS, load_env, resolve_key

# Both lists contain many non-text models; hide these unless --all
OPENAI_SKIP = ("embedding", "tts", "whisper", "dall-e", "transcribe", "realtime", "audio",
               "image", "moderation", "search", "davinci", "babbage", "computer-use", "sora")
GEMINI_SKIP = ("tts", "image", "lyria", "banana", "transcribe", "robotics", "computer-use")


def redact(text, key):
    text = text.replace(key, "<key>") if key else text
    return re.sub(r"(sk-[\w*\-]{4,}|AIza[\w\-]{10,})", "<key>", text)


def list_models(provider, key):
    base = PROVIDERS[provider][0]
    if provider == "openai":
        r = httpx.get(f"{base}/models", headers={"authorization": f"Bearer {key}"}, timeout=20)
        r.raise_for_status()
        return sorted(m["id"] for m in r.json()["data"]), None
    if provider == "anthropic":
        r = httpx.get(f"{base}/v1/models", params={"limit": 1000},
                      headers={"x-api-key": key, "anthropic-version": "2023-06-01"}, timeout=20)
        r.raise_for_status()
        return [m["id"] for m in r.json()["data"]], None
    if provider == "gemini":
        r = httpx.get(f"{base}/v1beta/models", params={"pageSize": 1000},
                      headers={"x-goog-api-key": key}, timeout=20)
        r.raise_for_status()
        models = r.json().get("models", [])
        # streaming is not listed separately: any generateContent model can use streamGenerateContent
        text = {m["name"].removeprefix("models/") for m in models
                if "generateContent" in m.get("supportedGenerationMethods", [])}
        return sorted(m["name"].removeprefix("models/") for m in models), text
    raise ValueError(provider)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("providers", nargs="*", default=["openai", "anthropic", "gemini"])
    ap.add_argument("--all", action="store_true", help="do not filter the model list")
    args = ap.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")

    load_env()
    for prov in args.providers:
        env, key = resolve_key(prov)
        if not key:
            print(f"[{prov}] no key ({env} not set in environment or .env)")
            continue
        try:
            ids, stream = list_models(prov, key)
        except httpx.HTTPStatusError as e:
            print(f"[{prov}] key from {env}: HTTP {e.response.status_code} "
                  f"{redact(e.response.text, key)[:300]}")
            continue
        except httpx.HTTPError as e:
            print(f"[{prov}] key from {env}: network error {type(e).__name__}")
            continue
        shown = ids
        if not args.all:
            if prov == "openai":
                shown = [i for i in ids if not any(s in i for s in OPENAI_SKIP)]
            elif prov == "gemini":
                shown = [i for i in ids if i in stream and not any(s in i for s in GEMINI_SKIP)]
        note = " (text generation)" if prov == "gemini" and not args.all else ""
        print(f"[{prov}] key from {env}: OK, {len(ids)} models, showing {len(shown)}{note}")
        line = "   "
        for i in shown:
            if len(line) + len(i) > 110:
                print(line)
                line = "   "
            line += " " + i
        if line.strip():
            print(line)


if __name__ == "__main__":
    main()
