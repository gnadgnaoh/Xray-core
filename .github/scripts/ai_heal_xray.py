#!/usr/bin/env python3
"""Autonomous AI fixer for gnadgnaoh/Xray-core upstream syncs.

Features (senior-engineer commit-aware + cross-file 1-shot batching):
- Commit-aware context: includes `git log --oneline -n 20 HEAD..upstream/main` so AI
  knows the intent of every upstream commit.
- DD/UD/DU unmerged entry handling before hunk resolution.
- Cross-file 1-shot hunk batching: resolves up to 10 hunks / 18,000 chars across ALL
  conflicted files in a single API call instead of sequential file-by-file calls.
- Tight fast LLMClient: HTTP_TIMEOUT=60, MAX_SECONDS=300, 5xx retries (3, 8), max 2
  discovered fallback models, quota-aware 429 skip, progressive 400 fallback, token logging.
- Surgical Phase 2 error-fix: ±25-line snippets around Go compiler/test errors (capped
  at 6000 chars) + exact-once search/replace edits.

Exit codes:
  0 = conflicts resolved & `go build` + `go test` succeeded
  1 = AI ran but could not produce a passing build/test
  2 = AI secrets are not configured (caller should fall back to opening an Issue)
"""

import json
import os
import random
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path.cwd().resolve()
MAX_ROUNDS = int(os.environ.get("AI_MAX_ROUNDS", "3"))
HTTP_TIMEOUT = int(os.environ.get("AI_HTTP_TIMEOUT", "60"))
MAX_SECONDS = int(os.environ.get("AI_MAX_SECONDS", "300"))
EFFORT = os.environ.get("AI_REASONING_EFFORT", "low").strip()
MAX_TOKENS = int(os.environ.get("AI_MAX_TOKENS", "8192"))
SNIPPET_CAP = 6000
BATCH_MAX_HUNKS = 10
BATCH_MAX_CHARS = 18000

HUNK_SCHEMA = {
    "name": "hunk_resolutions",
    "strict": True,
    "schema": {
        "type": "object",
        "properties": {
            "summary": {"type": "string"},
            "cannot_fix": {"type": "boolean"},
            "resolutions": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "integer"},
                        "replacement": {"type": "string"},
                    },
                    "required": ["id", "replacement"],
                    "additionalProperties": False,
                },
            },
        },
        "required": ["summary", "cannot_fix", "resolutions"],
        "additionalProperties": False,
    },
}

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
9. Compatibility with upstream package moves (app/dns/types, app/routing, app/router/session, buf.Link) and removed s.cone.
10. DNS-over-TLS nameserver (tls:// and tls+local:// in app/dns/nameserver_tls.go)."""

SYSTEM_HUNK = (
    "You are a senior Go engineer maintaining gnadgnaoh/Xray-core (branch huskydg/xhuskydg).\n"
    + HUSKY_CONTEXT
    + "\nUse the upstream commit log to understand the intent of every change.\n"
    "For EACH numbered conflict hunk (`id`), return ONLY valid JSON:\n"
    '{"summary": "short summary", "cannot_fix": false, "resolutions": [{"id": 0, "replacement": "..."}]}'
)

SYSTEM_FIX = (
    "You are a senior Go engineer maintaining gnadgnaoh/Xray-core (branch huskydg/xhuskydg).\n"
    + HUSKY_CONTEXT
    + "\nFix the reported build/test error using minimal search/replace edits.\n"
    "Return Fix Plan JSON directly whenever the provided snippets are enough:\n"
    '{"summary": "short summary", "cannot_fix": false, "edits": [{"path": "relative/path.go", "search": "exact unique text", "replace": "new text"}]}\n'
    "ONLY if essential context is truly missing (e.g., symbol/API definition in another file or upstream diff), you may make ONE `inspect` request before your Fix Plan:\n"
    '{"thought": "what is missing", "inspect": [{"tool": "read_file", "path": "relative/path.go", "ref": "local|upstream", "start_line": 1, "end_line": 180}]}\n'
    "Inspect tools: `read_file` (`path,ref,start_line,end_line`), `search_code` (`query,path,ref,limit`), `git_upstream` (`action: diff_file|diff_stat|log,path,limit`).\n"
    "Each `search` MUST match exactly once in the target file. Never edit files inside .github/. If unsafe, set cannot_fix=true."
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
        r"embed|image|tts|audio|live|vision|robotics|learnlm|gemma|aqa|imagen|veo|lite|nano|computer|argon|neon|carbon|2\.5"
    )
    tried_set = set(tried or ())
    ok = [i for i in clean if re.match(r"(gemini|claude)", i) and not skip.search(i) and i not in tried_set]

    def rank(i):
        # Prefer Gemini 4 free-tier models (helium/hydrogen), then gemini-3.8-flash; skip deprecated 2.5 (404) & paid neon/carbon (429).
        priority = {"gemini-helium": 0, "gemini-4-helium": 1, "gemini-4-hydrogen": 2, "gemini-3.8-flash": 3}
        is_preview = ("preview" in i or "exp" in i)
        nums = [float(n) for n in re.findall(r"\d+(?:\.\d+)?", i)[:2]] or [0]
        return (priority.get(i, 10), is_preview, not re.search(r"helium|hydrogen|flash", i), -nums[0], i)

    return sorted(ok, key=rank)[:2]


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

    def _retry_after(self, err, lo=1.0, hi=20.0):
        hdrs = getattr(err, "headers", None)
        if not hdrs:
            return None
        val = hdrs.get("Retry-After")
        if val and str(val).strip().replace(".", "", 1).isdigit():
            return max(lo, min(hi, float(val)))
        return None

    def _ask_once(self, name, messages, response_schema=None):
        self.last_http_code = None
        dropped = self.dropped_opts.setdefault(name, set())
        attempt = 0
        while True:
            self._check_deadline()
            payload = {"model": name, "temperature": 0, "messages": messages}
            if MAX_TOKENS > 0 and "max_tokens" not in dropped:
                payload["max_tokens"] = MAX_TOKENS
            if response_schema and "json_schema" not in dropped and "response_format" not in dropped:
                payload["response_format"] = {"type": "json_schema", "json_schema": response_schema}
            elif "response_format" not in dropped:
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
                cached = int((usage.get("prompt_tokens_details") or {}).get("cached_tokens") or 0)
                self.total_calls += 1
                self.prompt_tokens += pt
                self.completion_tokens += ct
                self.total_tokens += tt
                elapsed = time.monotonic() - t0
                cache_note = f", cached={cached}" if cached > 0 else ""
                log(f"AI fixer: answer of {name} ({elapsed:.1f}s, in={pt}, out={ct}{cache_note}, finish={finish_reason})")
                obj = extract_json_object(content)
                if obj is None:
                    hint = " [TRUNCATED: raise AI_MAX_TOKENS]" if finish_reason == "length" else ""
                    log(f"AI fixer: invalid JSON from {name} (len={len(content)}){hint}: {content[:200]!r}")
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
                    if response_schema and "json_schema" not in dropped:
                        log(f"AI fixer: {name} HTTP 400{snippet}; falling back to json_object")
                        dropped.add("json_schema")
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
                        wait = self._retry_after(e, 5.0, 20.0) or (10.0 + random.uniform(0.5, 3.0))
                    else:
                        self.exhausted_models.add(name)
                        wait = None
                elif code in (500, 502, 503, 504):
                    if attempt < 2:
                        wait = self._retry_after(e, 1.0, 20.0) or (2.0 * (2 ** attempt) + random.uniform(0.5, 2.0))
                    else:
                        wait = None
                elif code is None:
                    wait = (2.0 + random.uniform(0.5, 1.5)) if attempt == 0 else None
                else:
                    wait = None
                log(f"AI fixer: {name} failed: {e}{snippet}" + (f", retrying in {wait:.1f}s" if wait else ""))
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
            with urllib.request.urlopen(req, timeout=30) as r:
                ids = [m.get("id", "") for m in json.load(r).get("data", [])]
        except Exception as e:  # noqa: BLE001
            log(f"AI fixer: cannot list models: {e}")
            return []
        return rank_discovered_models(ids, self.tried)

    def chat_messages_json(self, messages, response_schema=None):
        quota_429_count = 0
        if self.active_model and self.active_model not in self.exhausted_models:
            ans = self._ask_once(self.active_model, messages, response_schema=response_schema)
            if ans is not None:
                return ans
            if self.last_http_code == 429:
                quota_429_count += 1
                if quota_429_count >= 2:
                    raise RuntimeError("quota exhausted across multiple models (429)")

        for name in self.tried:
            if name == self.active_model or name in self.exhausted_models:
                continue
            ans = self._ask_once(name, messages, response_schema=response_schema)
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
                ans = self._ask_once(name, messages, response_schema=response_schema)
                if ans is not None:
                    log(f"::warning::AI fixer: configured model failed, {name} answered.")
                    self.active_model = name
                    return ans
                if self.last_http_code == 429:
                    quota_429_count += 1
                    if quota_429_count >= 2:
                        raise RuntimeError("quota exhausted across multiple models (429)")

        raise RuntimeError("all AI models failed")

    def chat_json(self, system_prompt, user_prompt, response_schema=None):
        return self.chat_messages_json([
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ], response_schema=response_schema)


def conflict_files():
    r = run(["git", "diff", "--name-only", "--diff-filter=U"])
    return [line.strip() for line in r.stdout.splitlines() if line.strip()]


def upstream_commit_log():
    r = run(["git", "log", "--oneline", "-n", "20", "HEAD..upstream/main"])
    if r.returncode == 0 and r.stdout.strip():
        return r.stdout.strip()
    return "(no upstream commit summary available)"


def handle_delete_modify_conflicts():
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


def _safe_rel_path(raw_path):
    if not isinstance(raw_path, str) or not raw_path.strip():
        return None
    rel = raw_path.strip().replace("\\", "/").lstrip("/")
    norm = os.path.normpath(rel).replace("\\", "/")
    if norm in ("", ".", "..") or norm.startswith("../") or norm.startswith("/") or norm == ".git" or norm.startswith(".git/"):
        return None
    return norm


def tool_read_file(path, ref="local", start_line=1, end_line=180):
    p = _safe_rel_path(path)
    if not p:
        return f"Invalid path: {path}"
    try:
        start_line = max(1, int(start_line))
        end_line = max(start_line, int(end_line))
    except (TypeError, ValueError):
        start_line, end_line = 1, 180
    if end_line - start_line + 1 > 200:
        end_line = start_line + 199
    if ref == "local":
        fp = (ROOT / p).resolve()
        if not str(fp).startswith(str(ROOT) + os.sep) or not fp.is_file():
            return f"Local file does not exist: {p}"
        text = fp.read_text(encoding="utf-8", errors="replace")
    elif ref == "upstream":
        r = run(["git", "show", f"upstream/main:{p}"])
        if r.returncode != 0:
            return f"File {p} not found in upstream/main"
        text = r.stdout
    else:
        return f"Unsupported ref: {ref}"
    lines = text.splitlines()
    total = len(lines)
    if start_line > total:
        return f"{p} has only {total} lines."
    numbered = "\n".join(f"{i:5d} {lines[i - 1]}" for i in range(start_line, min(end_line, total) + 1))
    return f"[{p} @ {ref}, lines {start_line}-{min(end_line, total)} of {total}]\n{numbered}"[:5000]


def tool_search_code(query, path="", ref="local", limit=40):
    if not isinstance(query, str) or not query:
        return "query is required."
    try:
        limit = max(1, min(int(limit), 80))
    except (TypeError, ValueError):
        limit = 40
    pref = _safe_rel_path(path) if path else ""
    if path and pref is None:
        return "Invalid path."
    if ref == "local":
        cmd = ["git", "grep", "-n", "-E", "-e", query]
        if pref:
            cmd.extend(["--", pref])
    elif ref == "upstream":
        cmd = ["git", "grep", "-n", "-E", "-e", query, "upstream/main"]
        if pref:
            cmd.extend(["--", pref])
    else:
        return f"Unsupported ref: {ref}"
    r = run(cmd)
    if r.returncode not in (0, 1):
        return f"search error: {r.stderr.strip()}"
    lines = r.stdout.splitlines()
    if not lines:
        return "(no matches)"
    out = "\n".join(lines[:limit])
    if len(lines) > limit:
        out += f"\n... ({len(lines) - limit} more matches omitted)"
    return out[:4000]


def tool_git_upstream(action="diff_file", path="", limit=20):
    try:
        limit = max(1, min(int(limit), 40))
    except (TypeError, ValueError):
        limit = 20
    pref = _safe_rel_path(path) if path else ""
    if path and pref is None:
        return "Invalid path."
    if action == "diff_stat":
        cmd = ["git", "diff", "--stat", "HEAD", "upstream/main"]
        if pref:
            cmd.extend(["--", pref])
        return (run(cmd).stdout or "(no diff)")[:5000]
    if action == "diff_file":
        if not pref:
            return "path is required for diff_file."
        return (run(["git", "diff", "-U3", "HEAD", "upstream/main", "--", pref]).stdout or f"(no diff for {pref})")[:5000]
    if action == "log":
        cmd = ["git", "log", "--oneline", f"-n{limit}", "HEAD..upstream/main"]
        if pref:
            cmd.extend(["--", pref])
        return (run(cmd).stdout or "(no commits)")[:4000]
    return f"Unknown git_upstream action: {action}"


def run_inspect(item):
    if not isinstance(item, dict):
        return "Malformed inspect item."
    tool = item.get("tool")
    if tool == "read_file":
        return tool_read_file(**{k: item[k] for k in ("path", "ref", "start_line", "end_line") if k in item})
    if tool == "search_code":
        return tool_search_code(**{k: item[k] for k in ("query", "path", "ref", "limit") if k in item})
    if tool == "git_upstream":
        return tool_git_upstream(**{k: item[k] for k in ("action", "path", "limit") if k in item})
    return f"Unknown inspect tool: {tool}"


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


def resolve_all_conflicts_batched(conflicts, client):
    file_states = {}
    all_items = []
    commit_ctx = upstream_commit_log()

    for rel in conflicts:
        fp = ROOT / rel
        if not fp.is_file():
            continue
        text = fp.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
        matches = list(HUNK_RE.finditer(text))
        if not matches:
            run(["git", "add", rel])
            continue
        file_states[rel] = (text, matches)
        for local_idx, m in enumerate(matches):
            before = text[: m.start()].splitlines()[-12:]
            after = text[m.end() :].splitlines()[:12]
            gid = len(all_items)
            payload = (
                f"### Hunk id={gid} | file=`{rel}` (hunk {local_idx + 1}/{len(matches)})\n"
                f"Before:\n```\n" + "\n".join(before) + "\n```\n"
                f"HEAD:\n```\n{m.group(1)}```\n"
                f"UPSTREAM:\n```\n{m.group(2)}```\n"
                f"After:\n```\n" + "\n".join(after) + "\n```\n"
            )
            all_items.append((gid, rel, local_idx, payload))

    if not all_items:
        return

    batches = []
    cur_batch, cur_chars = [], 0
    for item in all_items:
        sz = len(item[3])
        if cur_batch and (len(cur_batch) >= BATCH_MAX_HUNKS or cur_chars + sz > BATCH_MAX_CHARS):
            batches.append(cur_batch)
            cur_batch, cur_chars = [], 0
        cur_batch.append(item)
        cur_chars += sz
    if cur_batch:
        batches.append(cur_batch)

    repl_by_gid = {}
    log(f"AI resolving {len(all_items)} hunk(s) across {len(file_states)} file(s) in {len(batches)} batch(es)...")
    for b_idx, batch in enumerate(batches, start=1):
        prompt = (
            f"## Upstream Commits Being Merged\n```\n{commit_ctx}\n```\n\n"
            f"## Conflict Hunks (batch {b_idx}/{len(batches)})\n"
            + "\n".join(x[3] for x in batch)
        )
        res = client.chat_json(SYSTEM_HUNK, prompt, response_schema=HUNK_SCHEMA)
        if res.get("cannot_fix"):
            raise RuntimeError(f"AI cannot_fix: {res.get('summary', '')}")
        for entry in res.get("resolutions") or []:
            eid = entry.get("id", entry.get("index"))
            rep = entry.get("replacement")
            if isinstance(eid, int) and isinstance(rep, str):
                repl_by_gid[eid] = rep

    for rel, (text, matches) in file_states.items():
        parts = []
        cursor = 0
        for local_idx, m in enumerate(matches):
            gid = next(x[0] for x in all_items if x[1] == rel and x[2] == local_idx)
            if gid not in repl_by_gid:
                raise RuntimeError(f"AI omitted resolution for hunk id={gid} in {rel}")
            rep = repl_by_gid[gid].replace("\r\n", "\n")
            if rep and not rep.endswith("\n"):
                rep += "\n"
            parts.append(text[cursor : m.start()])
            parts.append(rep)
            cursor = m.end()
        parts.append(text[cursor:])
        if not safe_write(rel, "".join(parts)):
            raise RuntimeError(f"Refused unsafe write: {rel}")
        run(["git", "add", rel])
        log(f"  -> resolved {rel} ({len(matches)} hunk(s))")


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

    conflicts = conflict_files()
    if conflicts:
        try:
            resolve_all_conflicts_batched(conflicts, client)
        except Exception as e:  # noqa: BLE001
            log(f"AI batched hunk resolution failed: {e}")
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
        messages = [
            {"role": "system", "content": SYSTEM_FIX},
            {"role": "user", "content": prompt},
        ]
        inspect_used = False
        res = None
        while True:
            try:
                res = client.chat_messages_json(messages)
            except Exception as e:  # noqa: BLE001
                log(f"AI call failed: {e}")
                return 1
            if res.get("inspect") and not inspect_used:
                inspect_used = True
                thought = str(res.get("thought") or "").replace("\n", " ").strip()
                if thought:
                    log(f"  inspect thought: {thought[:200]}")
                insp_res = []
                for idx, item in enumerate(res["inspect"][:4], start=1):
                    t_name = item.get("tool") if isinstance(item, dict) else "invalid"
                    out = run_inspect(item)
                    first = (out.splitlines()[0] if out else "(empty)")[:140]
                    log(f"  inspect[{idx}] {t_name} -> {first}")
                    insp_res.append(f"### Inspect {idx}: {t_name}\n{out}")
                messages.append({"role": "assistant", "content": json.dumps(res)})
                messages.append({
                    "role": "user",
                    "content": "\n\n".join(insp_res)[:10000] + "\n\nNow return your Fix Plan JSON.",
                })
                continue
            break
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
