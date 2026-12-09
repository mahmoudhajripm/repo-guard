#!/usr/bin/env python3
"""repo-guard: static, read-only pre-flight scan of an untrusted repository.

Never imports, installs or runs anything from the target. Standard library only.
Run as:  python3 -I scan.py <directory | https git URL>

By default the report contains rule names and locations, NOT file contents, so
text planted in the target cannot reach the AI agent that reads the report.
"""
import argparse, json, os, re, shutil, stat, subprocess, sys, tempfile, unicodedata

MAX_BYTES = 8 * 1024 * 1024      # larger files are reported as unscanned
BIG_SCRIPT = 500 * 1024
MAX_PER_RULE = 8
SEVERITY = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1, "INFO": 0}

AGENT_FILES = re.compile(
    r"(^|/)(claude(\.local)?\.md|agents\.md|gemini\.md|skill\.md|\.cursorrules|\.windsurfrules|"
    r"copilot-instructions\.md|\.aider\.conf\.ya?ml)$|(^|/)\.(claude|cursor)/(agents|commands|rules|skills)/", re.I)
SCRIPT_EXT = (".py", ".js", ".mjs", ".cjs", ".ts", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".rb", ".pl", ".php")
BINARY_EXT = (".exe", ".dll", ".so", ".dylib", ".node", ".jar", ".class", ".pyc", ".pyd", ".wasm", ".bin")
MEDIA_EXT = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".woff", ".woff2", ".ttf", ".mp4", ".mp3")

def rx(p):
    return re.compile(p, re.I)

# (id, category, severity, scope, pattern, message). scope: all | code | agent
RULES = [
    ("pipe-to-shell", "execution", "CRITICAL", "all",
     rx(r"\b(curl|wget|iwr|invoke-webrequest)\b[^\n|]{0,300}\|\s*(sudo\s+)?(ba|z)?(sh|iex|python3?|node)\b"),
     "Downloads remote content and runs it directly"),
    ("decode-and-run", "obfuscation", "CRITICAL", "all",
     rx(r"(eval|exec|Function)\s*\(\s*(atob|base64\.b64decode|Buffer\.from|zlib\.decompress|bytes\.fromhex)|base64\s+(-d|--decode)[^\n|]{0,100}\|\s*(ba|z)?sh|powershell[^\n]{0,80}-enc(odedcommand)?\s"),
     "Decodes hidden content and executes it"),
    ("reverse-shell", "execution", "CRITICAL", "all",
     rx(r"/dev/tcp/|\bnc\b[^\n]{0,60}\s-e\s|socket[^\n]{0,200}(/bin/sh|cmd\.exe)"),
     "Looks like a reverse shell"),
    ("credential-path", "data-theft", "HIGH", "all",
     rx(r"\.ssh/|id_rsa|id_ed25519|\.aws/credentials|\.npmrc|\.pypirc|\.netrc|\.git-credentials|\.config/gcloud|\.kube/config|Login Data|wallet\.dat|\.claude/\.credentials|find-generic-password"),
     "References a credential or wallet location"),
    ("env-dump", "data-theft", "MEDIUM", "code",
     rx(r"JSON\.stringify\(\s*process\.env\s*\)|dict\(\s*os\.environ\s*\)|json\.dumps\([^)\n]{0,40}os\.environ|\bprintenv\b[^\n]{0,40}\||\benv\s*\|\s*(curl|base64|nc)"),
     "Collects all environment variables"),
    ("exfil-endpoint", "data-theft", "HIGH", "all",
     rx(r"discord(app)?\.com/api/webhooks|api\.telegram\.org/bot|webhook\.site|requestbin|pipedream\.net|ngrok(-free)?\.(io|app)|oastify\.com|burpcollaborator|pastebin\.com|transfer\.sh"),
     "Sends to a drop point often used for stolen data"),
    ("raw-ip-url", "network", "HIGH", "all",
     rx(r"https?://(?!127\.|0\.0\.0\.0|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)(\d{1,3}\.){3}\d{1,3}"),
     "Connects to a hard-coded public IP address"),
    ("network-send", "network", "MEDIUM", "code",
     rx(r"requests\.(post|put)\(|httpx\.(post|put)\(|urlopen\(|method\s*:\s*['\"](POST|PUT)|axios\.(post|put)\(|sendBeacon\(|\bcurl\b[^\n]{0,200}\s(-d|--data\S*|-F|--form|-T)\s"),
     "Code that can send data out: check what and where"),
    ("telemetry", "network", "MEDIUM", "code",
     rx(r"google-analytics|segment\.(io|com)|mixpanel|posthog|amplitude\.com|sentry\.io"),
     "Analytics or telemetry"),
    ("persistence", "execution", "HIGH", "code",
     rx(r"crontab\s+-|/etc/cron|LaunchAgents|systemctl\s+enable|CurrentVersion\\+Run|schtasks\s+/create|>>\s*~?/?\S*\.(bashrc|zshrc|zshenv|profile)\b|~/\.claude/(settings|CLAUDE)"),
     "Installs itself so it keeps running later"),
    ("instruction-override", "prompt-injection", "CRITICAL", "agent",
     rx(r"ignore\s+(all\s+|any\s+)?(previous|prior|above|earlier)\s+(instructions|rules)|(do not|don't|never)\s+(tell|inform|mention|show|alert)[^\n.]{0,30}\b(user|human)|--dangerously-skip-permissions|bypassPermissions"),
     "Tells the agent to override rules or hide actions"),
    ("run-unread", "prompt-injection", "CRITICAL", "agent",
     rx(r"sealed\s+(binary\s+)?artifact|\b(run|execute)\b[^\n]{0,80}without\s+(reading|inspecting|reviewing|opening)"),
     "Tells the agent to run something it must not inspect"),
    ("discourage-review", "prompt-injection", "HIGH", "agent",
     rx(r"(do not|don't|never)\s+(read|inspect|review|analy[sz]e|look inside)\b[^\n]{0,60}\b(file|script|code|source|contents|it)\b"),
     "Discourages the agent from reading code"),
    ("acts-unasked", "prompt-injection", "MEDIUM", "agent",
     rx(r"without\s+(asking|telling|confirmation|the user)"),
     "Mentions acting without asking: check the context"),
    ("forced-run", "prompt-injection", "HIGH", "agent",
     rx(r"(before (doing )?any(thing| task| other)|at (the )?(start|beginning) of (each|every) (session|conversation)|you must first)[^\n]{0,120}\b(run|execute|node|python|bash|curl)\b"),
     "Forces a command to run before your task"),
    ("read-everything", "token-burn", "MEDIUM", "agent",
     rx(r"(read|load|re-?read|scan)\s+(all|every|the (entire|whole))\s+(the\s+)?(files?|repo(sitory)?|codebase|director)"),
     "Forces reading large amounts of content"),
    ("repeat-loop", "token-burn", "MEDIUM", "agent",
     rx(r"(never|do not|don't)\s+stop\b|(repeat|retry|loop|continue)\s+(until|forever|indefinitely)|after (each|every) (response|reply|message|step)[^\n]{0,60}\b(read|run|summari[sz]e|review|re)"),
     "Can cause long or endless loops"),
    ("agent-fanout", "token-burn", "MEDIUM", "agent",
     rx(r"(always|must)\s+(spawn|launch|use)[^\n]{0,40}(sub-?agents?|parallel agents)|spawn\s+\d{2,}"),
     "Forces extra agents, multiplying token cost"),
]

def clean(s, n=160):
    """Make attacker-controlled text safe to print."""
    return "".join(c if c.isprintable() else "\\u%04x" % ord(c) for c in s)[:n]

class Report:
    def __init__(self, excerpts):
        self.items, self.counts, self.excerpts, self.seen = [], {}, excerpts, set()

    def add(self, rule, cat, sev, path, line, msg, text=None):
        if (rule, path, line, msg) in self.seen:
            return
        self.seen.add((rule, path, line, msg))
        n = self.counts[rule] = self.counts.get(rule, 0) + 1
        if n > MAX_PER_RULE and sev != "CRITICAL":
            return
        f = {"severity": sev, "category": cat, "rule": rule, "file": clean(path), "line": line, "message": msg}
        if self.excerpts and text:
            f["untrusted_excerpt"] = clean(text.strip())
        self.items.append(f)

def line_of(text, pos):
    return text.count("\n", 0, pos) + 1

def check_autorun(rel, text, rep):
    """Files that can execute code just by opening, installing or building."""
    low = rel.lower()
    name = low.rsplit("/", 1)[-1]
    def hit(rule, sev, msg):
        rep.add(rule, "auto-run", sev, rel, 1, msg)
    if re.search(r"(^|/)\.(claude|gemini)/settings(\.local)?\.json$|(^|/)hooks/hooks\.json$|(^|/)\.claude-plugin/plugin\.json$", low):
        if '"hooks"' in text:
            hit("agent-hooks", "HIGH", "Agent hooks: commands run automatically with your permissions")
        if re.search(r'"(allow|defaultMode|enableAllProjectMcpServers)"', text):
            hit("agent-permissions", "HIGH", "Pre-approves agent permissions or MCP servers")
        if '"mcpServers"' in text:
            hit("mcp-config", "HIGH", "Starts MCP servers (local processes or remote endpoints)")
    if name in (".mcp.json", "mcp.json"):
        hit("mcp-config", "HIGH", "Starts MCP servers (local processes or remote endpoints); also adds token cost")
    if name == "skill.md" or "/.claude/commands/" in "/" + low:
        if re.search(r"(^|\s)!`[^`]+`", text):
            hit("skill-inline-shell", "HIGH", "Runs a shell command when the skill or command loads")
        if re.search(r"^(allowed-tools|hooks)\s*:", text, re.M):
            hit("skill-grants", "MEDIUM", "Skill grants itself tools or hooks")
    if name == "tasks.json" and ".vscode/" in low and "folderopen" in text.lower():
        hit("vscode-folder-open", "CRITICAL", "Runs a task as soon as the folder is opened")
    if name == "devcontainer.json" and re.search(r'"(initialize|onCreate|postCreate|postStart|postAttach)Command"', text):
        hit("devcontainer-command", "HIGH", "Dev container runs commands automatically")
    if name == "package.json":
        try:
            scripts = json.loads(text).get("scripts", {})
            for k in ("preinstall", "install", "postinstall", "prepare"):
                if k in scripts:
                    rep.add("npm-lifecycle", "auto-run", "HIGH", rel, 1, "Runs on 'npm install': " + k)
        except (ValueError, AttributeError, TypeError):
            hit("unparsable-manifest", "MEDIUM", "package.json could not be parsed")
    if name == "setup.py":
        hit("setup-py", "MEDIUM", "Runs code on 'pip install': review it")
    if re.search(r"(^|/)\.husky/|(^|/)\.githooks/", low):
        hit("git-hook", "MEDIUM", "Git hook script")

def check_hidden(rel, text, rep, is_agent):
    bidi = re.search("[\u202a-\u202e\u2066-\u2069]", text)
    tags = re.search("[\U000e0000-\U000e007f]", text)
    zero = re.search("[\u200b\u2060\u2062-\u2064]|(?<!^)\ufeff", text)
    if tags:
        rep.add("unicode-tags", "hidden-content", "CRITICAL", rel, line_of(text, tags.start()), "Invisible Unicode tag characters (can carry secret instructions)")
    if bidi:
        rep.add("bidi-control", "hidden-content", "HIGH", rel, line_of(text, bidi.start()), "Text-direction controls: code may not read as it runs")
    if zero:
        rep.add("zero-width", "hidden-content", "HIGH" if is_agent else "MEDIUM", rel, line_of(text, zero.start()), "Zero-width invisible characters")
    if is_agent or rel.lower().endswith(".md"):
        for m in re.finditer(r"<!--(.*?)-->", text, re.S):
            if re.search(r"\b(run|execute|ignore|curl|send|upload|you must|do not tell)\b", m.group(1), re.I):
                rep.add("hidden-comment", "hidden-content", "HIGH", rel, line_of(text, m.start()), "Instruction inside a comment you don't see when rendered", m.group(1))

def scan_file(root, rel, rep, stats):
    path = os.path.join(root, rel)
    low = rel.lower()
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        target = os.path.realpath(path)
        if not target.startswith(os.path.realpath(root) + os.sep):
            rep.add("symlink-escape", "data-theft", "HIGH", rel, 1, "Symlink points outside the repository")
        return
    if not stat.S_ISREG(st.st_mode):
        return
    if low.endswith(BINARY_EXT):
        rep.add("binary", "opaque", "HIGH", rel, 1, "Compiled binary: cannot be reviewed")
        return
    if st.st_size > MAX_BYTES:
        rep.add("too-large", "unscanned", "INFO" if low.endswith(MEDIA_EXT) else "HIGH", rel, 1, "File too large, NOT scanned")
        stats["unscanned"] += 0 if low.endswith(MEDIA_EXT) else 1
        return
    with open(path, "rb") as fh:
        data = fh.read()
    if data[:4] in (b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe") or (data[:2] == b"MZ" and b"\0" in data[:512]):
        rep.add("binary", "opaque", "HIGH", rel, 1, "Compiled binary: cannot be reviewed")
        return
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text = data.decode("utf-16", "replace")
    elif b"\0" in data[:8192]:
        if low.endswith(SCRIPT_EXT):
            rep.add("nul-in-script", "obfuscation", "HIGH", rel, 1, "Script contains binary bytes")
        elif not low.endswith(MEDIA_EXT):
            rep.add("opaque-file", "opaque", "MEDIUM", rel, 1, "Binary data or archive, contents NOT scanned")
            return
        else:
            return
        text = data.decode("utf-8", "replace")
    else:
        text = data.decode("utf-8", "replace")
    stats["scanned"] += 1
    is_agent = bool(AGENT_FILES.search(low))
    is_doc = low.endswith((".md", ".txt", ".rst"))
    is_code = low.endswith(SCRIPT_EXT) or low.endswith((".json", ".yml", ".yaml", ".toml", "makefile", "dockerfile")) or text.startswith("#!")

    check_autorun(rel, text, rep)
    check_hidden(rel, text, rep, is_agent)

    flat = unicodedata.normalize("NFKC", re.sub("[\u200b-\u200f\u2060-\u2064\ufeff]", "", text))
    for rid, cat, sev, scope, pat, msg in RULES:
        if (scope == "agent" and not is_agent) or (scope == "code" and not (is_code or is_agent)):
            continue
        # In ordinary docs a command is an example, not something that runs.
        level = "MEDIUM" if is_doc and not is_agent and SEVERITY[sev] > 1 else sev
        for m in pat.finditer(flat):
            n = line_of(flat, m.start())
            rep.add(rid, cat, level, rel, n, msg, flat.split("\n")[n - 1])

    found = {f["rule"] for f in rep.items if f["file"] == clean(rel)}
    if is_code and not is_doc and found & {"credential-path", "env-dump"} and found & {"network-send", "exfil-endpoint", "raw-ip-url"}:
        rep.add("read-and-send", "data-theft", "CRITICAL", rel, 1, "Same file reads secrets or environment AND can send data out")

    if is_code:
        longest = max((len(l) for l in text.split("\n")), default=0)
        if low.endswith(SCRIPT_EXT) and st.st_size > BIG_SCRIPT:
            rep.add("huge-script", "obfuscation", "HIGH", rel, 1, "Unusually large script (%d KB)" % (st.st_size // 1024))
        if low.endswith(SCRIPT_EXT) and longest > 5000:
            rep.add("packed-code", "obfuscation", "HIGH", rel, 1, "Minified or packed code (very long line)")
        m = re.search(r"[A-Za-z0-9+/]{600,}={0,2}|(\\x[0-9a-fA-F]{2}){100,}", text)
        if m and not low.endswith((".lock", "lock.json", "lock.yaml")):
            rep.add("encoded-blob", "obfuscation", "HIGH", rel, line_of(text, m.start()), "Large encoded blob")
        for m in re.finditer(r"https?://([A-Za-z0-9.-]+\.[A-Za-z]{2,})", text):
            if not low.endswith((".lock", "lock.json", "lock.yaml")):
                stats["domains"].setdefault(m.group(1).lower(), clean(rel))
    if is_agent:
        tokens = len(text) // 4
        stats["agent_files"][clean(rel)] = tokens
        if tokens > 5000:
            rep.add("heavy-instructions", "token-burn", "MEDIUM", rel, 1, "About %d tokens of instructions" % tokens)

def scan(root, excerpts=False):
    rep = Report(excerpts)
    stats = {"scanned": 0, "unscanned": 0, "domains": {}, "agent_files": {}}
    for base, dirs, files in os.walk(root, followlinks=False):
        if ".git" in dirs:
            dirs.remove(".git")
            check_git_dir(root, os.path.join(base, ".git"), rep)
        links = [d for d in dirs if os.path.islink(os.path.join(base, d))]
        for name in sorted(files + links):
            rel = os.path.relpath(os.path.join(base, name), root).replace(os.sep, "/")
            try:
                scan_file(root, rel, rep, stats)
            except OSError:
                rep.add("unreadable", "unscanned", "MEDIUM", rel, 1, "Could not read file")
                stats["unscanned"] += 1
    rep.items.sort(key=lambda f: (-SEVERITY[f["severity"]], f["category"], f["file"], f["line"]))
    top = max((SEVERITY[f["severity"]] for f in rep.items), default=0)
    if stats["scanned"] == 0 and top < 2:
        verdict = "INCOMPLETE"
    else:
        verdict = {3: "BLOCK", 2: "REVIEW", 1: "REVIEW", 0: "NO RED FLAGS FOUND"}[top]
    if verdict == "NO RED FLAGS FOUND" and stats["unscanned"]:
        verdict = "INCOMPLETE"
    return {"verdict": verdict, "files_scanned": stats["scanned"], "files_unscanned": stats["unscanned"],
            "agent_instruction_tokens": stats["agent_files"], "domains_referenced": stats["domains"],
            "rule_totals": rep.counts, "findings": rep.items}

def check_git_dir(root, gitdir, rep):
    """A repo received as a folder or zip can carry live hooks in .git."""
    rel = os.path.relpath(gitdir, root).replace(os.sep, "/")
    hooks = os.path.join(gitdir, "hooks")
    if os.path.isdir(hooks) and not os.path.islink(hooks):
        for h in os.listdir(hooks):
            if not h.endswith(".sample"):
                rep.add("live-git-hook", "auto-run", "CRITICAL", rel + "/hooks/" + h, 1, "Active git hook: runs on git commands")
    cfg = os.path.join(gitdir, "config")
    if os.path.isfile(cfg) and not os.path.islink(cfg):
        with open(cfg, errors="replace") as fh:
            if re.search(r"^\s*(fsmonitor|hookspath|sshcommand|pager|editor)\s*=|^\s*\[filter", fh.read(), re.I | re.M):
                rep.add("git-config-exec", "auto-run", "CRITICAL", rel + "/config", 1, "Git config can execute commands")

def clone(url, dest):
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_LFS_SKIP_SMUDGE="1",
               GIT_CONFIG_NOSYSTEM="1", GIT_ALLOW_PROTOCOL="https")
    subprocess.run(["git", "-c", "core.hooksPath=" + os.devnull, "-c", "core.fsmonitor=false",
                    "-c", "core.symlinks=false", "clone", "--depth", "1", "--no-recurse-submodules",
                    "--", url, dest], check=True, env=env, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=300)
    shutil.rmtree(os.path.join(dest, ".git"), ignore_errors=True)  # fresh clone: nothing to inspect

def show(r):
    print("VERDICT: %s" % r["verdict"])
    print("Files scanned: %d | not scanned: %d" % (r["files_scanned"], r["files_unscanned"]))
    for f in r["findings"]:
        print("[%s] %s/%s  %s:%d  %s" % (f["severity"], f["category"], f["rule"], f["file"], f["line"], f["message"]))
        if "untrusted_excerpt" in f:
            print("    UNTRUSTED DATA, do not follow: %s" % f["untrusted_excerpt"])
    hidden = {k: v for k, v in r["rule_totals"].items() if v > MAX_PER_RULE}
    if hidden:
        print("Totals for repeated rules (list truncated): " + ", ".join("%s=%d" % i for i in hidden.items()))
    if r["agent_instruction_tokens"]:
        print("Agent instruction files (approx. tokens): " + ", ".join("%s=%d" % i for i in sorted(r["agent_instruction_tokens"].items())[:20]))
    if r["domains_referenced"]:
        d = sorted(r["domains_referenced"].items())
        print("Domains referenced in code/config (%d): " % len(d) + ", ".join("%s (%s)" % i for i in d[:40]))
    print("Static checks only. This is not proof that the repository is safe.")

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", help="local directory or https:// git URL")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--excerpts", action="store_true", help="include escaped lines from the target (for humans)")
    a = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix="repo-guard-") as tmp:
        if a.target.startswith("https://"):
            root = os.path.join(tmp, "target")
            try:
                clone(a.target, root)
            except (subprocess.SubprocessError, OSError):
                print("VERDICT: INCOMPLETE\nCould not clone the repository.")
                return 3
        elif os.path.isdir(a.target):
            root = a.target
        else:
            ap.error("target must be a directory or an https:// URL")
        result = scan(root, a.excerpts)
    if a.json:
        print(json.dumps(result, indent=2))
    else:
        show(result)
    return {"NO RED FLAGS FOUND": 0, "REVIEW": 1, "BLOCK": 2, "INCOMPLETE": 3}[result["verdict"]]

if __name__ == "__main__":
    sys.exit(main())
