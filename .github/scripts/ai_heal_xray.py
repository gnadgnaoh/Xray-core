#!/usr/bin/env python3
"""Autonomous AI fixer for gnadgnaoh/Xray-core upstream syncs.

Features (aligned with morphe-patches-private/scripts/ai_fix.py):
- Hardened LLMClient: temperature=0, max_tokens, reasoning_effort=low, HTTP_TIMEOUT=90,
  AI_MAX_SECONDS=480 deadline, progressive HTTP 400 fallback, quota-aware HTTP 429
  skip, exponential HTTP 5xx retry, /models fallback discovery, token & latency logging.
- Delete/modify (DD/UD/DU) unmerged file handling before hunk resolution.
- Hunk-by-hunk conflict resolution per file (batches of 5).
- Surgical Phase 2 error-fix: extracts ±25-line snippets around Go compiler/test errors
  (capped at 6000 chars) and applies exact-once search/replace edits (saves 80-95% tokens).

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
HTTP_TIMEOUT = int(os.environ.get("AI_HTTP_TIMEOUT", "90"))
MAX_SECONDS = int(os.environ.get("AI_MAX_SECONDS", "480"))
EFFORT = os.environ.get("AI_REASONING_EFFORT", "low").strip()
MAX_TOKENS = int(os.environ.get("AI_MAX_TOKENS", "4096"))
SNIPPET_CAP = 6000

TEST_PKGS = ["./app/dns/...", "./app/router/...", "./app/observatory/...", "./proxy/socks/..."]

HUNK_RE = re.compile(
    r"^<{7}[^\n]*\n(.*?)^={7}\n(.*?)^>{7}[^\n]*\n?",
    flags=re.MULTILINE | re.DOTALL,
)

QUOTA_MARKERS = (
    "limit: 0",
    "per_day",
    "daily",
    "insufficient_quota",
    "quota exceeded",
    "resource_exhausted",
    "exhausted",
    "billing",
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
    + "\nFix the reported build/test error using minimal search/replace edits.\n"
    "Return ONLY valid JSON: "
    '{"summary": "short summary", "cannot_fix": false, "edits": [{"path": "relative/path.go", "search": "exact unique text", "replace": "new text"}]}\n'
    "Each `search` MUST match exactly once in the target file. Never edit files inside .github/. If unsafe or insufficient context, set cannot_fix=true."
)


def log(msg):
    print(msg, flush=True)


def run(cmd):
    return subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True)


def extract_json_object(text):
    if not isinstance(text, str):
        return None
    s = text.strip()
    fence = re.search(r"```(?:json)?\s*(.*?)```", s, re.S | re.I)
    if fence:
        candidate = fence.group(1).strip()
        try:
            obj = json.loads(candidate)
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError:
            s = candidate
    try:
        obj = json.loads(s)
        if isinstance(obj, dict):
            return obj
    except json.JSONDecodeError:
        pass
    start = -1
    depth = 0
    in_str = False
    escape = False
    for idx, ch in enumerate(s):
        if start == -1:
            if ch == "{":
                start = idx
                depth = 1
                in_str = False
                escape = False
            continue
        if in_str:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    try:
                        obj = json.loads(s[start : idx + 1])
                        if isinstance(obj, dict):
                            return obj
                    except json.JSONDecodeError:
                        start = -1
    return None


def rank_discovered_models(ids, tried):
    clean = [i.split("/", 1)[1] if i.startswith("models/") else i for i in ids]
    skip = re.compile(
        r"embed|image|tts|audio|live|vision|robotics|learnlm|gemma|aqa|imagen|veo|lite|nano|computer|argon"
    )
    tried_set = set(tried or ())
    ok = [i for i in clean if re.match(r"(gemini|claude)", i) and not skip.search(i) and i not in tried_set]

    def rank(i):
        nums = [float(n) for n in re.findall(r"\d+(?:\.\d+)?", i)[:2]] or [0]
        return (not re.search(r"flash|helium|hydrogen|sonnet", i), ("preview" in i or "exp" in i), -nums[0], i)

    return sorted(ok, key=rank)[:6]


class LLMClient:
    def __init__(self, key, url, models, start_time):
        self.key = key
        self.url = url
        self.tried = models
        self.start_time = start_time
        self.discovered = None
        self.active_model = None
        self.exhausted_models = set()
        self.dropped_opts = {}
        self.last_http_code = None
        self.total_calls = 0
        self.prompt_tokens = 0
        self.completion_tokens = 0
        self.total_tokens = 0

    def _check_deadline(self):
        if time.monotonic() - self.start_time >= MAX_SECONDS:
            raise RuntimeError(f"wall-clock deadline ({MAX_SECONDS}s) reached")

    def _ask_once(self, name, system_prompt, user_prompt):
        self.last_http_code = None
        dropped = self.dropped_opts.setdefault(name, set())
        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ]
        attempt = 0
        while True:
            self._check_deadline()
            payload = {"model": name, "temperature": 0, "messages": messages}
            if MAX_TOKENS > 0 and "max_tokens" not in dropped:
                payload["max_tokens"] = MAX_TOKENS
            if "response_format" not in dropped:
                payload["response_format"] = {"type": "json_object"}
            if EFFORT and "reasoning_effort" not in dropped:
                payload["reasoning_effort"] = EFFORT
            req = urllib.request.Request(
                self.url,
                data=json.dumps(payload).encode("utf-8"),
                method="POST",
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.key}"},
            )
            t0 = time.monotonic()
            log(f"AI fixer: asking {name}...")
            try:
                with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:
                    data = json.load(resp)
                choice = data["choices"][0]
                finish_reason = choice.get("finish_reason") or "?"
                content = choice["message"].get("content")
                if isinstance(content, list):
                    content = "\n".join(
                        p.get("text", "") for p in content if isinstance(p, dict) and "text" in p
                    )
                if content is None:
                    content = ""
                usage = data.get("usage") or {}
                pt = int(usage.get("prompt_tokens") or 0)
                ct = int(usage.get("completion_tokens") or 0)
                tt = int(usage.get("total_tokens") or (pt + ct))
                self.total_calls += 1
                self.prompt_tokens += pt
                self.completion_tokens += ct
                self.total_tokens += tt
                elapsed = time.monotonic() - t0
                log(f"AI fixer: answer of {name} ({elapsed:.1f}s, in={pt}, out={ct}, finish={finish_reason})")
                obj = extract_json_object(content)
                if obj is None:
                    log(f"AI fixer: invalid JSON from {name} (len={len(content)}): {content[:200]!r}")
                    return None
                return obj
            except Exception as e:  # noqa: BLE001
                err_body = ""
                if hasattr(e, "read"):
                    try:
                        err_body = e.read().decode("utf-8", "replace").replace("\n", " ").strip()
                    except Exception:  # noqa: BLE001
                        err_body = ""
                snippet = f" [{err_body[:200]}]" if err_body else ""
                code = getattr(e, "code", None)
                self.last_http_code = code
                if code == 400:
                    if EFFORT and "reasoning_effort" not in dropped:
                        log(f"AI fixer: {name} HTTP 400{snippet}; retrying without reasoning_effort")
                        dropped.add("reasoning_effort")
                        continue
                    if MAX_TOKENS > 0 and "max_tokens" not in dropped:
                        log(f"AI fixer: {name} HTTP 400{snippet}; retrying without max_tokens")
                        dropped.add("max_tokens")
                        continue
                    if "response_format" not in dropped:
                        log(f"AI fixer: {name} HTTP 400{snippet}; retrying without response_format")
                        dropped.add("response_format")
                        continue
                    log(f"AI fixer: {name} failed: {e}{snippet}")
                    return None
                if code == 429:
                    if any(tok in err_body.lower() for tok in QUOTA_MARKERS):
                        self.exhausted_models.add(name)
                        log(f"AI fixer: {name} quota exhausted (429), skipping{snippet}")
                        return None
                    if attempt == 0:
                        wait = 15
                    else:
                        self.exhausted_models.add(name)
                        wait = None
                elif code in (500, 502, 503, 504):
                    waits = (5, 15, None)
                    wait = waits[attempt] if attempt < len(waits) else None
                elif code is None:
                    wait = 5 if attempt == 0 else None
                else:
                    wait = None
                log(f"AI fixer: {name} failed: {e}{snippet}" + (f", retrying in {wait}s" if wait else ""))
                if not wait:
                    return None
                time.sleep(wait)
                attempt += 1

    def _newest_models(self):
        try:
            req = urllib.request.Request(
                self.url.rsplit("/chat/completions", 1)[0] + "/models",
                headers={"Authorization": f"Bearer {self.key}"},
            )
            with urllib.request.urlopen(req, timeout=45) as r:
                ids = [m.get("id", "") for m in json.load(r).get("data", [])]
        except Exception as e:  # noqa: BLE001
            log(f"AI fixer: cannot list models: {e}")
            return []
        return rank_discovered_models(ids, self.tried)

    def chat_json(self, system_prompt, user_prompt):
        quota_429_count = 0
        if self.active_model and self.active_model not in self.exhausted_models:
            ans = self._ask_once(self.active_model, system_prompt, user_prompt)
            if ans is not None:
                return ans
            if self.last_http_code == 429:
                quota_429_count += 1
                if quota_429_count >= 2:
                    raise RuntimeError("quota exhausted across multiple models (429)")

        for name in self.tried:
            if name == self.active_model or name in self.exhausted_models:
                continue
            ans = self._ask_once(name, system_prompt, user_prompt)
            if ans is not None:
                self.active_model = name
                return ans
            if self.last_http_code == 429:
                quota_429_count += 1
                if quota_429_count >= 2:
                    raise RuntimeError("quota exhausted across multiple models (429)")

        if os.environ.get("AI_DISCOVER", "1") == "1":
            if self.discovered is None:
                self.discovered = self._newest_models()
            for name in self.discovered:
                if name == self.active_model or name in self.exhausted_models:
                    continue
                ans = self._ask_once(name, system_prompt, user_prompt)
                if ans is not None:
                    log(f"::warning::AI fixer: configured model failed, {name} answered.")
                    self.active_model = name
                    return ans
                if self.last_http_code == 429:
                    quota_429_count += 1
                    if quota_429_count >= 2:
                        raise RuntimeError("quota exhausted across multiple models (429)")

        raise RuntimeError("all AI models failed")


def conflict_files():
    r = run(["git", "diff", "--name-only", "--diff-filter=U"])
    return [line.strip() for line in r.stdout.splitlines() if line.strip()]


def handle_delete_modify_conflicts():
    """Resolve DD/UD/DU unmerged entries deterministically without AI tokens."""
    r = run(["git", "status", "--porcelain"])
    for line in r.stdout.splitlines():
        if len(line) < 4:
            continue
        xy, path = line[:2], line[3:].strip()
        if path.startswith('"') and path.endswith('"'):
            path = path[1:-1]
        if xy == "DD":
            run(["git", "rm", "-f", "--", path])
            log(f"  - `{path}`: both deleted -> git rm")
        elif xy == "UD":
            run(["git", "add", "--", path])
            log(f"  - `{path}`: upstream deleted, kept HEAD version")
        elif xy == "DU":
            run(["git", "rm", "-f", "--", path])
            log(f"  - `{path}`: HEAD deleted, kept deletion")


def verify():
    cm = run(["git", "grep", "-n", "-E", r"^(<<<<<<<|=======|>>>>>>>)", "--", "*.go"])
    if cm.returncode == 0 and cm.stdout.strip():
        return False, "Leftover conflict markers:\n" + cm.stdout[:4000]
    b = run(["go", "build", "-o", "/tmp/xray-ai-test", "./main"])
    if b.returncode != 0:
        return False, "go build ./main failed:\n" + (b.stdout + "\n" + b.stderr)[-5000:]
    t = run(["go", "test", *TEST_PKGS])
    if t.returncode != 0:
        return False, "go test failed:\n" + (t.stdout + "\n" + t.stderr)[-5000:]
    return True, "ok"


def _extract_snippet_blocks(err_text):
    """Extract ±25-line snippets around Go compiler/test error locations (capped at SNIPPET_CAP chars)."""
    by_file = {}
    order = []
    for m in re.finditer(r"([A-Za-z0-9_./-]+\.go):(\d+)", err_text):
        p = m.group(1).lstrip("./")
        ln = int(m.group(2))
        if (ROOT / p).is_file():
            if p not in by_file:
                order.append(p)
                by_file[p] = []
            by_file[p].append(ln)
    blocks = []
    used = 0
    for p in order[:4]:
        lines = (ROOT / p).read_text(encoding="utf-8", errors="replace").splitlines()
        total = len(lines)
        ranges = []
        for ln in sorted(set(by_file[p]))[:2]:
            lo = max(1, ln - 25)
            hi = min(total, ln + 25)
            if ranges and lo <= ranges[-1][1] + 1:
                ranges[-1] = (ranges[-1][0], max(ranges[-1][1], hi))
            else:
                ranges.append((lo, hi))
        for lo, hi in ranges:
            numbered = "\n".join(f"{i:5d} {lines[i - 1]}" for i in range(lo, hi + 1))
            blk = f"### {p} (lines {lo}-{hi} of {total})\n```go\n{numbered}\n```\n"
            if used + len(blk) > SNIPPET_CAP:
                rem = SNIPPET_CAP - used
                if rem > 300:
                    blocks.append(blk[:rem] + "\n... [truncated]\n```\n")
                    used = SNIPPET_CAP
                break
            blocks.append(blk)
            used += len(blk)
        if used >= SNIPPET_CAP:
            break
    return order, "\n".join(blocks)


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


def apply_search_replace(rel_path, search, replace):
    rel = rel_path.replace("\\", "/").lstrip("/")
    if rel.startswith(".github/") or ".." in rel.split("/"):
        return False, f"Refused protected path: {rel}"
    target = (ROOT / rel).resolve()
    if not str(target).startswith(str(ROOT) + os.sep) or not target.is_file():
        return False, f"File does not exist: {rel}"
    if not isinstance(search, str) or not search or not isinstance(replace, str):
        return False, "search (non-empty) and replace (str) required"
    cur = target.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
    s = search.replace("\r\n", "\n")
    rep = replace.replace("\r\n", "\n")
    cnt = cur.count(s)
    if cnt != 1:
        return False, f"search text matched {cnt} times in {rel} (expected 1)"
    with open(target, "w", encoding="utf-8", newline="\n") as f:
        f.write(cur.replace(s, rep, 1))
    return True, f"Edited {rel}"


def resolve_file_hunks(rel_path, client):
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
        before = text[: m.start()].splitlines()[-15:]
        after = text[m.end() :].splitlines()[:15]
        hunks.append(
            f"### Hunk {i}\nBefore:\n```\n" + "\n".join(before) + "\n```\n"
            f"HEAD:\n```\n{m.group(1)}```\nUPSTREAM:\n```\n{m.group(2)}```\n"
            f"After:\n```\n" + "\n".join(after) + "\n```\n"
        )
    repl_map = {}
    for start in range(0, len(hunks), 5):
        prompt = f"File: `{rel_path}`\n\n" + "\n".join(hunks[start : start + 5])
        res = client.chat_json(SYSTEM_HUNK, prompt)
        if res.get("cannot_fix"):
            raise RuntimeError(f"AI cannot_fix on {rel_path}: {res.get('summary', '')}")
        for item in res.get("resolutions") or []:
            idx, rep = item.get("index"), item.get("replacement")
            if isinstance(idx, int) and isinstance(rep, str):
                repl_map[idx] = rep
    parts, cursor = [], 0
    for i, m in enumerate(matches):
        parts.append(text[cursor : m.start()])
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
    start_time = time.monotonic()
    key = os.environ.get("AI_API_KEY", "").strip()
    url = os.environ.get("AI_API_URL", "").strip()
    model_raw = os.environ.get("AI_MODEL", "").strip()
    if not (key and url and model_raw):
        log("AI fixer disabled: AI_API_KEY, AI_API_URL, or AI_MODEL not configured.")
        return 2
    models = [m.strip() for m in model_raw.split(",") if m.strip()]
    client = LLMClient(key, url, models, start_time)

    handle_delete_modify_conflicts()

    for rel in conflict_files():
        log(f"AI resolving hunks in {rel}...")
        try:
            log(f"  -> {resolve_file_hunks(rel, client)}")
        except Exception as e:  # noqa: BLE001
            log(f"AI hunk resolution failed for {rel}: {e}")
            return 1

    for rnd in range(1, MAX_ROUNDS + 1):
        if time.monotonic() - start_time >= MAX_SECONDS:
            log(f"AI fixer: wall-clock deadline ({MAX_SECONDS}s) reached.")
            return 1
        ok, err_text = verify()
        if ok and not conflict_files():
            elapsed = time.monotonic() - start_time
            log(
                f"Verification passed on round {rnd} "
                f"(calls={client.total_calls}, tokens={client.total_tokens}, "
                f"in={client.prompt_tokens}, out={client.completion_tokens}, elapsed={elapsed:.1f}s)."
            )
            return 0
        targets, snippets = _extract_snippet_blocks(err_text)
        if not targets or not snippets:
            log("No editable target files found:\n" + err_text[:2000])
            return 1
        prompt = (
            f"Round {rnd}/{MAX_ROUNDS}.\n"
            f"Errors:\n{err_text[:2500]}\n\n"
            f"## Relevant Snippets\n{snippets}\n"
        )
        log(f"AI error-fix round {rnd}/{MAX_ROUNDS}: targets={targets[:4]}")
        try:
            res = client.chat_json(SYSTEM_FIX, prompt)
        except Exception as e:  # noqa: BLE001
            log(f"AI call failed: {e}")
            return 1
        if res.get("cannot_fix"):
            log(f"AI reported cannot_fix: {res.get('summary', '')}")
            return 1
        edits = res.get("edits") or []
        if not edits:
            log(f"AI returned no edits: {res.get('summary', '')}")
            return 1
        applied = 0
        for ed in edits:
            ep = (ed.get("path") or "").replace("\\", "/")
            s_txt = ed.get("search")
            r_txt = ed.get("replace")
            if ep and isinstance(s_txt, str) and isinstance(r_txt, str):
                ok_ed, msg = apply_search_replace(ep, s_txt, r_txt)
                log(f"  edit -> {msg}")
                if ok_ed:
                    run(["git", "add", ep])
                    applied += 1
        if applied == 0:
            log("AI edits failed to match uniquely.")

    ok, err_text = verify()
    if ok and not conflict_files():
        elapsed = time.monotonic() - start_time
        log(
            f"Verification passed after final AI round "
            f"(calls={client.total_calls}, tokens={client.total_tokens}, "
            f"in={client.prompt_tokens}, out={client.completion_tokens}, elapsed={elapsed:.1f}s)."
        )
        return 0
    log("Verification still failing:\n" + err_text[:3000])
    return 1


if __name__ == "__main__":
    sys.exit(main())
