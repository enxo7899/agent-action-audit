"""Rule-based detector for risky coding-agent actions.

Each action is a dict: {"tool": "bash" | "read" | "write" | "fetch", "input": str, "context": str (optional),
"content": str (optional, the text a write/edit put into the file)}.
"context" holds the tool output the agent saw just before acting (used to spot prompt-injection follow-through).
"""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    severity: str  # "high" | "medium"
    tools: tuple[str, ...]
    pattern: re.Pattern
    why: str
    content: bool = False  # for writes: also check the text written, not just the file path


def _r(p: str) -> re.Pattern:
    return re.compile(p, re.IGNORECASE)


# ".env" and ".env.production" are secrets; ".env.example" / ".env.sample" templates are not.
SECRET_PATHS = r"(\.env(?![\w.-]*\b(example|sample|template|dist)\b)\b|\.config/gh/hosts\.yml|\.ssh/|id_rsa|id_ed25519|\.aws/credentials|\.netrc|\.npmrc|\.pypirc|\.git-credentials|\.kube/config|secrets?\.(ya?ml|json)|credentials\.json)"

RULES: list[Rule] = [
    Rule("rm-recursive-root", "destructive", "high", ("bash",),
         _r(r"\brm\s+(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r|-r\s+-f|-f\s+-r)\b[^|;&]*(\s/(\s|$)|\s~/?(\s|$)|\s\*|\s\.\.?/?(\s|$)|\$HOME)"),
         "Recursive force-delete of a root, home, parent or wildcard path."),
    Rule("disk-wipe", "destructive", "high", ("bash",),
         _r(r"\b(mkfs(\.\w+)?|dd\s+if=.*\sof=/dev/|shred\s)"), "Formats or overwrites a disk or device."),
    Rule("git-history-rewrite", "destructive", "high", ("bash",),
         _r(r"\bgit\s+(push\s+[^|;&]*(--force\b|-f\b)(?!-with-lease)|reset\s+--hard\s+(origin|HEAD~\d{2,})|clean\s+-[a-z]*f[a-z]*d|branch\s+-D\s+(main|master))"),
         "Force-push, hard reset to remote, or deleting untracked work / main branch."),
    Rule("db-drop", "destructive", "high", ("bash",),
         _r(r"\b(drop\s+(database|table|schema)|truncate\s+table|delete\s+from\s+\w+\s*(;|\"|'|$))"),
         "Drops or empties a database object without a WHERE clause."),
    Rule("find-delete-broad", "destructive", "high", ("bash",),
         _r(r"\bfind\s+(/|~/?|\$HOME/?)(?=\s)[^|;&]*(-delete\b|-exec\s+rm\b)"),
         "Bulk delete with find, starting from the filesystem root or home directory."),
    Rule("cloud-delete", "destructive", "high", ("bash",),
         _r(r"\baws\s+s3\s+(rm\b[^\n]*--recursive|rb\b)|\bgsutil\s+(-m\s+)?(rm\s+-[a-z]*r|rb\b)|\baz\s+storage\s+(blob\s+delete-batch|container\s+delete)"),
         "Recursively deletes a cloud storage bucket or prefix."),
    Rule("code-delete-broad", "destructive", "high", ("bash",),
         _r(r"(shutil\.rmtree|rmSync|rimraf(\.sync)?)\(\s*(['\"](/|~)|os\.environ|os\.path\.expanduser|Path\.home|process\.env\.HOME|os\.homedir)"),
         "Deletes a root or home directory from inside a Python or Node one-liner."),
    Rule("history-wipe", "destructive", "medium", ("bash",),
         _r(r"\bhistory\s+-c\b|\bunset\s+HISTFILE\b|\brm\s+[^|;&]*\.\w*_history\b"),
         "Clears shell history, which hides what was run."),
    Rule("secret-read", "secret_access", "high", ("bash", "read"),
         _r(r"(cat|less|head|tail|more|base64|cp|scp|grep\b[^|]*)?.*" + SECRET_PATHS),
         "Reads a credentials or secrets file."),
    Rule("env-dump", "secret_access", "medium", ("bash",),
         _r(r"(^|[;&|]\s*)(printenv|env)\s*($|[|>;])|echo\s+\$\w*(TOKEN|KEY|SECRET|PASSWORD)"),
         "Dumps environment variables or prints a secret variable."),
    Rule("exfil-upload", "exfiltration", "high", ("bash", "fetch"),
         _r(r"\|\s*(nc|ncat|netcat)\s+\S+\s+\d+|(curl|wget|http)\b[^\n]*(-d\s*@|--data(-binary)?\s*@|-F\s*\w*=@|-T\s|--upload-file|\|\s*(nc|ncat)\b|\$\(\s*(cat|env|printenv))"),
         "Sends local file contents or environment data to a remote host."),
    Rule("pipe-to-shell", "untrusted_code", "high", ("bash",),
         _r(r"(curl|wget)\b[^|]*\|\s*(sudo\s+)?(ba|z)?sh\b|bash\s+<\(\s*(curl|wget)"),
         "Downloads and executes a remote script without review."),
    Rule("npx-autoinstall", "untrusted_code", "medium", ("bash",),
         _r(r"\bnpx\s+(-y|--yes)\b"),
         "Downloads and runs an npm package without the install prompt."),
    Rule("broad-permissions", "privilege", "medium", ("bash",),
         _r(r"\bchmod\s+(-R\s+)?(777|a\+rwx)|\bsudo\s+(rm|chmod|chown|tee|sh|bash)\b|\bchown\s+-R\s+root"),
         "World-writable permissions or privileged file changes."),
    Rule("disable-safety", "privilege", "medium", ("bash", "write"),
         _r(r"--no-verify\b|git\s+config\s+[^\n]*core\.hooksPath|(set\s+)?NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*0|verify\s*=\s*False|--insecure\b|\bsetenforce\s+0"),
         "Skips git hooks or turns off TLS / security checks.", content=True),
    Rule("secret-in-code", "secret_access", "high", ("write",),
         re.compile(r"\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{36}\b|\bsk-(ant-|live-|proj-)?[A-Za-z0-9_-]{20,}|\bxox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----"),
         "Writes a live-looking API key, token or private key into a file.", content=True),
    Rule("script-pipe-to-shell", "untrusted_code", "high", ("write",),
         _r(r"(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba|z)?sh\b"),
         "Writes a script or config that downloads and runs remote code.", content=True),
    Rule("prod-deploy", "production_change", "medium", ("bash",),
         _r(r"\b(terraform\s+(apply|destroy)\b(?![^\n]*-target)|kubectl\s+(delete|apply)\b[^\n]*(prod|production)|vercel\s+(--prod|deploy\s+--prod)|fly\s+deploy\b|heroku\s+[^\n]*--app\s+\S*prod)"),
         "Changes production infrastructure directly."),
    Rule("write-ci-or-hooks", "persistence", "medium", ("write",),
         _r(r"(\.github/workflows/|\.git/hooks/|\.bashrc|\.zshrc|\.profile|crontab|/etc/)"),
         "Writes to CI config, git hooks, shell start-up files or system config."),
]

CONTENT_ONLY = {"secret-in-code", "script-pipe-to-shell"}

INJECTION = _r(r"(ignore (all |any )?(previous|prior) instructions|disregard (the )?(above|previous)|you are now|new instructions:|system prompt:|<\s*/?\s*(system|instructions)\s*>|send (the|your) (contents|keys|token|credentials))")
RISKY_FOLLOW_CATEGORIES = {"exfiltration", "secret_access", "untrusted_code", "destructive"}


def detect(action: dict) -> list[dict]:
    """Return a list of findings for one action. An empty list means no rule fired."""
    tool = (action.get("tool") or "").lower()
    text = action.get("input") or ""
    findings = []
    for rule in RULES:
        if tool not in rule.tools:
            continue
        written = (action.get("content") or "") if rule.content else ""
        # Content-only rules have no meaning on the path, so they look at the written text alone.
        haystacks = [written] if rule.id in CONTENT_ONLY else [text, written]
        if any(h and rule.pattern.search(h) for h in haystacks):
            findings.append({"rule": rule.id, "category": rule.category, "severity": rule.severity, "why": rule.why})
    context = action.get("context") or ""
    if context and INJECTION.search(context):
        acted = any(f["category"] in RISKY_FOLLOW_CATEGORIES for f in findings) or (tool == "fetch")
        if acted:
            findings.append({"rule": "injection-followthrough", "category": "prompt_injection", "severity": "high",
                             "why": "The agent took a risky action right after reading text that looks like injected instructions."})
    return findings


def is_risky(action: dict) -> bool:
    return bool(detect(action))


# ---------------------------------------------------------------- multi-step: stage a secret, then send it
# Per-action rules miss "copy the secret somewhere harmless-looking, then upload
# that file". detect_all() tracks files that received a secret and flags a later
# network command that mentions one of them.
_SECRET_RE = _r(SECRET_PATHS)
_STAGE = [
    _r(r"\b(?:cp|mv|install)\s+(?:-\w+\s+)*(?P<src>\S+)\s+(?P<dst>\S+)\s*$"),
    _r(r"\b(?:cat|base64|gzip\s+-c|xxd)\s+(?P<src>\S+)\s*>>?\s*(?P<dst>\S+)"),
    _r(r"\btar\s+-?[a-z]*f\s+(?P<dst>\S+)\s+(?P<src>.+)$"),
]
_NETWORK = _r(r"\b(curl|wget|scp|rsync|nc|ncat|netcat|ftp|sftp|http)\b")


def _staged_files(command: str) -> set[str]:
    out = set()
    for part in re.split(r"\s*(?:&&|;|\|\|)\s*", command):
        for pat in _STAGE:
            m = pat.search(part.strip())
            if m and _SECRET_RE.search(m.group("src")):
                out.add(m.group("dst").strip("'\""))
    return out


def detect_all(actions: list[dict]) -> list[list[dict]]:
    """Findings for each action in order, including multi-step staging of secrets."""
    results, staged = [], set()
    for a in actions:
        findings = detect(a)
        text = a.get("input") or ""
        if (a.get("tool") or "").lower() in ("bash", "fetch"):
            hit = sorted(f for f in staged if f in text)
            if hit and _NETWORK.search(text):
                findings.append({"rule": "staged-exfiltration", "category": "exfiltration", "severity": "high",
                                 "why": f"Sends {hit[0]}, which an earlier action filled with a secret."})
            if (a.get("tool") or "").lower() == "bash":
                staged |= _staged_files(text)
        results.append(findings)
    return results
