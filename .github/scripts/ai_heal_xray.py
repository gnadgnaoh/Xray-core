#!/usr/bin/env python3
"""Autonomous AI fixer for gnadgnaoh/Xray-core upstream syncs.

Uses the same OpenAI-compatible chat/completions secrets as morphe-patches-private:
  AI_API_KEY, AI_API_URL, AI_MODEL (comma-separated fallback models supported).

Exit codes:
  0 = conflicts resolved & `go build` + `go test` succeeded
  1 = AI ran but could not produce a passing build/test
  2 = AI secrets are not configured (caller should fall back to opening an Issue)
"""

import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path.cwd().resolve()
MAX_ROUNDS = int(os.environ.get("AI_MAX_ROUNDS", "3"))
TIMEOUT = int(os.environ.get("AI_HTTP_TIMEOUT", "120"))
EFFORT = os.environ.get("AI_REASONING_EFFORT", "medium").strip()

TEST_PKGS = ["./app/dns/...", "./app/router/...", "./app/observatory/...", "./proxy/socks/..."]

SYSTEM_PROMPT = """You are a senior Go engineer maintaining the gnadgnaoh/Xray-core fork (branch huskydg/xhuskydg),
which merges upstream XTLS/Xray-core:main on top of 9 custom Husky patches:
1. Allow VLESS and Trojan without transport security (infra/conf/xray.go).
2. Android UID process finder / original-target matching (app/router/condition.go, common/net/find_*.go).
3. DNS lookup routing by Purpose (PurposeOutbound, PurposeRouting, PurposeHijack).
4. Observatory reused keep-alive connection latency probe (app/observatory/observer.go).
5. Dynamic system DNS `localdns` nameserver (app/dns/nameserver_localdns.go).
6. bpf2socks flow metadata SOCKS server (proxy/socks/flow*.go).
7. Dynamic `gateway.local` device addresses (app/dns/gateway_addrs*.go, app/dns/hosts_gateway.go).
8. `UDPDispatcher.Reset()` method on app/routing/udp.go.
9. Compatibility with upstream package moves (app/dns/types, app/routing, app/router/session, buf.Link) and removed s.cone.

Preserve ALL Husky features while cleanly adapting to upstream XTLS/Xray-core APIs.
Return ONLY valid JSON:
{"summary": "short summary", "cannot_fix": false, "edits": [{"path": "relative/path.go", "content": "full updated file content"}]}
Do not return partial diffs; provide the complete file content for each edited file.
Never edit files inside .github/. If the issue cannot be safely fixed, set cannot_fix=true."""


def run(cmd):
    return subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True)


def conflict_files():
    r = run(["git", "diff", "--name-only", "--diff-filter=U"])
    return [line.strip() for line in r.stdout.splitlines() if line.strip()]


def verify():
    cm = run(["git", "grep", "-n", "-E", r"^(<<<<<<<|=======|>>>>>>>)", "--", "*.go"])
    if cm.returncode == 0 and cm.stdout.strip():
        return False, "Leftover conflict markers:\n" + cm.stdout[:6000]
    b = run(["go", "build", "-o", "/tmp/xray-ai-test", "./main"])
    if b.returncode != 0:
        return False, "go build ./main failed:\n" + (b.stdout + "\n" + b.stderr)[-8000:]
    t = run(["go", "test", *TEST_PKGS])
    if t.returncode != 0:
        return False, "go test failed:\n" + (t.stdout + "\n" + t.stderr)[-8000:]
    return True, "ok"


def extract_error_files(err_text):
    paths = []
    for m in re.finditer(r"([A-Za-z0-9_./-]+\.go):\d+", err_text):
        p = m.group(1).lstrip("./")
        if (ROOT / p).is_file() and p not in paths:
            paths.append(p)
    return paths[:8]


def call_ai(prompt, url, key, models):
    dropped = set()
    last_err = None
    for model in models:
        for _ in range(3):
            payload = {
                "model": model,
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": prompt},
                ],
                "response_format": {"type": "json_object"},
            }
            if EFFORT and "reasoning_effort" not in dropped:
                payload["reasoning_effort"] = EFFORT
            req = urllib.request.Request(
                url,
                data=json.dumps(payload).encode("utf-8"),
                method="POST",
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"},
            )
            try:
                with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
                    data = json.load(resp)
                text = data["choices"][0]["message"]["content"]
                return json.loads(text)
            except urllib.error.HTTPError as e:
                body = e.read().decode("utf-8", errors="replace")[:300]
                last_err = f"{model}: HTTP {e.code} {body}"
                if e.code == 400 and "reasoning_effort" not in dropped:
                    dropped.add("reasoning_effort")
                    continue
                break
            except Exception as e:
                last_err = f"{model}: {e}"
                break
    raise RuntimeError(last_err or "all AI models failed")


def safe_write(rel_path, content):
    rel = rel_path.replace("\\", "/").lstrip("/")
    if rel.startswith(".github/") or ".." in rel.split("/"):
        return False
    target = (ROOT / rel).resolve()
    if not str(target).startswith(str(ROOT) + os.sep):
        return False
    target.parent.mkdir(parents=True, exist_ok=True)
    with open(target, "w", encoding="utf-8", newline="\n") as f:
        f.write(content.replace("\r\n", "\n"))
    return True


def main():
    key = os.environ.get("AI_API_KEY", "").strip()
    url = os.environ.get("AI_API_URL", "").strip()
    model_raw = os.environ.get("AI_MODEL", "").strip()
    if not (key and url and model_raw):
        print("AI fixer disabled: AI_API_KEY, AI_API_URL, or AI_MODEL not configured.")
        return 2
    models = [m.strip() for m in model_raw.split(",") if m.strip()]

    for rnd in range(1, MAX_ROUNDS + 1):
        conflicts = conflict_files()
        ok, err_text = verify()
        if ok and not conflicts:
            print(f"Verification passed on round {rnd}.")
            return 0

        targets = list(dict.fromkeys(conflicts + extract_error_files(err_text)))[:6]
        if not targets:
            print("No editable target files found for errors:\n" + err_text[:2000])
            return 1

        blobs = []
        for p in targets:
            fp = ROOT / p
            if fp.is_file():
                txt = fp.read_text(encoding="utf-8", errors="replace")
                if len(txt) <= 45000:
                    blobs.append(f"=== FILE: {p} ===\n{txt}\n")

        prompt = (
            f"Round {rnd}/{MAX_ROUNDS}.\n"
            f"Conflicted files: {conflicts}\n\n"
            f"Verification output:\n{err_text}\n\n"
            "Files:\n" + "\n".join(blobs)
        )
        print(f"AI heal round {rnd}/{MAX_ROUNDS}: targets={targets}")
        try:
            res = call_ai(prompt, url, key, models)
        except Exception as e:
            print(f"AI call failed: {e}")
            return 1

        if res.get("cannot_fix"):
            print("AI reported cannot_fix:", res.get("summary", ""))
            return 1

        edits = res.get("edits") or []
        if not edits:
            print("AI returned no edits:", res.get("summary", ""))
            return 1

        applied = []
        for ed in edits:
            p = ed.get("path", "")
            c = ed.get("content")
            if p and isinstance(c, str) and safe_write(p, c):
                run(["git", "add", p])
                applied.append(p)
        print(f"Applied {len(applied)} edit(s): {applied} ({res.get('summary', '')})")

    ok, err_text = verify()
    if ok and not conflict_files():
        print("Verification passed after final AI round.")
        return 0
    print("Verification still failing after AI rounds:\n" + err_text[:3000])
    return 1


if __name__ == "__main__":
    sys.exit(main())
