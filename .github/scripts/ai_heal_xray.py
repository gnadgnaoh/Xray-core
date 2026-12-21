#!/usr/bin/env python3
"""Autonomous AI fixer for gnadgnaoh/Xray-core upstream syncs.

Uses hunk-by-hunk conflict resolution per file to stay fast and avoid HTTP timeouts,
then runs targeted Go compile/test fix rounds if needed.

Secrets (OpenAI-compatible chat/completions):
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
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path.cwd().resolve()
MAX_ROUNDS = int(os.environ.get("AI_MAX_ROUNDS", "3"))
TIMEOUT = int(os.environ.get("AI_HTTP_TIMEOUT", "180"))
EFFORT = os.environ.get("AI_REASONING_EFFORT", "medium").strip()

TEST_PKGS = ["./app/dns/...", "./app/router/...", "./app/observatory/...", "./proxy/socks/..."]

HUNK_RE = re.compile(
    r"^<{7}[^\n]*\n(.*?)^={7}\n(.*?)^>{7}[^\n]*\n?",
    flags=re.MULTILINE | re.DOTALL,
)

HUSKY_CONTEXT = """Preserve all 9 custom Husky patches on top of upstream XTLS/Xray-core:
1. Allow VLESS and Trojan without transport security (infra/conf/xray.go).
2. Android UID process finder / original-target matching (app/router/condition.go, common/net/find_*.go).
3. DNS lookup routing by Purpose (PurposeOutbound, PurposeRouting, PurposeHijack).
4. Observatory reused keep-alive connection latency probe (app/observatory/observer.go).
5. Dynamic system DNS `localdns` nameserver (app/dns/nameserver_localdns.go).
6. bpf2socks flow metadata SOCKS server (proxy/socks/flow*.go).
7. Dynamic `gateway.local` device addresses (app/dns/gateway_addrs*.go, app/dns/hosts_gateway.go).
8. `UDPDispatcher.Reset()` method on app/routing/udp.go.
9. Compatibility with upstream package moves (app/dns/types, app/routing, app/router/session, buf.Link) and removed s.cone."""

SYSTEM_HUNK = (
    "You are a senior Go engineer maintaining gnadgnaoh/Xray-core (branch huskydg/xhuskydg).\n"
    + HUSKY_CONTEXT
    + "\nReturn ONLY valid JSON: "
    '{"summary": "short summary", "cannot_fix": false, "resolutions": [{"index": 0, "replacement": "..."}]}'
)

SYSTEM_FIX = (
    "You are a senior Go engineer maintaining gnadgnaoh/Xray-core (branch huskydg/xhuskydg).\n"
    + HUSKY_CONTEXT
    + "\nReturn ONLY valid JSON: "
    '{"summary": "short summary", "cannot_fix": false, "edits": [{"path": "relative/path.go", "content": "full updated file content"}]}\n'
    "Never edit files inside .github/. If unsafe, set cannot_fix=true."
)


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
    return paths[:4]


def call_ai(system_prompt, user_prompt, url, key, models):
    dropped = set()
    last_err = None
    for model in models:
        for attempt in range(4):
            payload = {
                "model": model,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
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
                return json.loads(data["choices"][0]["message"]["content"])
            except urllib.error.HTTPError as e:
                body = e.read().decode("utf-8", errors="replace")[:300]
                last_err = f"{model}: HTTP {e.code} {body}"
                if e.code == 400 and "reasoning_effort" not in dropped:
                    dropped.add("reasoning_effort")
                    continue
                if e.code in (429, 500, 502, 503, 504) and attempt < 3:
                    wait = 5 * (2 ** attempt)
                    print(f"  transient HTTP {e.code}, retrying in {wait}s...")
                    time.sleep(wait)
                    continue
                break
            except Exception as e:
                last_err = f"{model}: {e}"
                if attempt < 2:
                    time.sleep(5 * (2 ** attempt))
                    continue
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


def resolve_file_hunks(rel_path, url, key, models):
    fp = ROOT / rel_path
    if not fp.is_file():
        return None
    text = fp.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
    matches = list(HUNK_RE.finditer(text))
    if not matches:
        run(["git", "add", rel_path])
        return "No conflict markers"
    hunks = []
    for i, m in enumerate(matches):
        before = text[:m.start()].splitlines()[-15:]
        after = text[m.end():].splitlines()[:15]
        hunks.append(
            f"### Hunk {i}\nBefore:\n```\n" + "\n".join(before) + "\n```\n"
            f"HEAD:\n```\n{m.group(1)}```\nUPSTREAM:\n```\n{m.group(2)}```\n"
            f"After:\n```\n" + "\n".join(after) + "\n```\n"
        )
    repl_map = {}
    for start in range(0, len(hunks), 5):
        prompt = f"File: `{rel_path}`\n\n" + "\n".join(hunks[start:start + 5])
        res = call_ai(SYSTEM_HUNK, prompt, url, key, models)
        if res.get("cannot_fix"):
            raise RuntimeError(f"AI cannot_fix on {rel_path}: {res.get('summary', '')}")
        for item in res.get("resolutions") or []:
            idx, rep = item.get("index"), item.get("replacement")
            if isinstance(idx, int) and isinstance(rep, str):
                repl_map[idx] = rep
    parts, cursor = [], 0
    for i, m in enumerate(matches):
        parts.append(text[cursor:m.start()])
        if i not in repl_map:
            raise RuntimeError(f"Missing hunk {i} resolution in {rel_path}")
        rep = repl_map[i].replace("\r\n", "\n")
        if rep and not rep.endswith("\n"):
            rep += "\n"
        parts.append(rep)
        cursor = m.end()
    parts.append(text[cursor:])
    if not safe_write(rel_path, "".join(parts)):
        raise RuntimeError(f"Refused unsafe write: {rel_path}")
    run(["git", "add", rel_path])
    return f"Resolved {len(matches)} hunk(s)"


def main():
    key = os.environ.get("AI_API_KEY", "").strip()
    url = os.environ.get("AI_API_URL", "").strip()
    model_raw = os.environ.get("AI_MODEL", "").strip()
    if not (key and url and model_raw):
        print("AI fixer disabled: AI_API_KEY, AI_API_URL, or AI_MODEL not configured.")
        return 2
    models = [m.strip() for m in model_raw.split(",") if m.strip()]

    for rel in conflict_files():
        print(f"AI resolving hunks in {rel}...")
        try:
            print("  ->", resolve_file_hunks(rel, url, key, models))
        except Exception as e:
            print(f"AI hunk resolution failed for {rel}: {e}")
            return 1

    for rnd in range(1, MAX_ROUNDS + 1):
        ok, err_text = verify()
        if ok and not conflict_files():
            print(f"Verification passed on round {rnd}.")
            return 0
        targets = extract_error_files(err_text)
        if not targets:
            print("No editable target files found:\n" + err_text[:2000])
            return 1
        for p in targets[:2]:
            fp = ROOT / p
            txt = fp.read_text(encoding="utf-8", errors="replace")
            if len(txt) > 55000:
                continue
            prompt = f"Round {rnd}/{MAX_ROUNDS}.\nErrors:\n{err_text}\n\n=== FILE: {p} ===\n{txt}\n"
            print(f"AI error-fix round {rnd}/{MAX_ROUNDS}: {p}")
            try:
                res = call_ai(SYSTEM_FIX, prompt, url, key, models)
            except Exception as e:
                print(f"AI call failed: {e}")
                return 1
            if res.get("cannot_fix"):
                print("AI reported cannot_fix:", res.get("summary", ""))
                return 1
            for ed in res.get("edits") or []:
                ep, ec = ed.get("path", ""), ed.get("content")
                if ep and isinstance(ec, str) and safe_write(ep, ec):
                    run(["git", "add", ep])

    ok, err_text = verify()
    if ok and not conflict_files():
        print("Verification passed after final AI round.")
        return 0
    print("Verification still failing:\n" + err_text[:3000])
    return 1


if __name__ == "__main__":
    sys.exit(main())
