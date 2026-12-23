#!/usr/bin/env python3
"""Agent Permission Auditor — ForgeHacks December 2026.

Built fresh during the ForgeHacks build period (opened 2026-12-20 12:00 ET /
2026-12-21 01:00 CST) by OYOLO. Paste an AI agent's tool / permission config
(JSON, or free text) and get: over-privilege findings with severity and
evidence, a 0-100 risk score, and a least-privilege rewrite you can diff.

Offline, zero dependencies, no API key: configs often contain secrets, so
nothing leaves the machine. Secrets found in the config are reported by
location only, never echoed back.
"""
from __future__ import annotations
import argparse, json, re, sys
from dataclasses import dataclass, field

# (pattern, severity points, title, why, fix)
RULES = [
    (r"\b(shell|exec|bash|subprocess|run_command|terminal)\b", 25,
     "Arbitrary shell execution",
     "A prompt-injected agent with a shell owns the host, not just the task.",
     "Replace with narrow, allowlisted commands; require human approval per run."),
    (r"(\*|all|any|unrestricted|full[_ ]?access|admin|root|sudo|superuser)", 20,
     "Wildcard / admin scope",
     "Wildcard scopes grant every future capability too, including ones not yet added.",
     "Enumerate exact scopes (e.g. read:issues) instead of * / admin."),
    (r"(write|delete|remove|drop|destroy|wipe|format)", 15,
     "Destructive write access",
     "Writes and deletes are irreversible; agents misread instructions more often than humans.",
     "Default to read-only; gate writes behind approval and soft-delete/undo."),
    (r"(payment|pay|transfer|withdraw|purchase|checkout|send_money|wallet)", 25,
     "Money movement",
     "Financial tools turn a reasoning error into a real loss, fast.",
     "Hard spending cap + per-transaction human confirmation; never auto-pay."),
    (r"(send_email|send_message|post|publish|tweet|reply_all)", 12,
     "Outbound messaging",
     "The agent can speak as you to anyone, including under prompt injection.",
     "Draft-only by default; human sends. Allowlist recipients."),
    (r"(filesystem|file_write|write_file|/home|~/|C:\\\\|root_dir|working_directory\s*[:=]\s*[\"']?/)", 15,
     "Broad filesystem access",
     "Home/root access exposes SSH keys, tokens and unrelated projects.",
     "Sandbox to one project directory; deny dotfiles and credential paths."),
    (r"(https?://\*|network\s*[:=]\s*[\"']?(all|any|unrestricted)|allow_all_domains|egress\s*[:=]\s*[\"']?open)", 15,
     "Unrestricted network egress",
     "Open egress is the exfiltration path for anything the agent can read.",
     "Domain allowlist; block metadata endpoints (169.254.169.254)."),
    (r"(browser|playwright|puppeteer|web[_ ]?fetch|http_request)", 8,
     "Browser / arbitrary fetch",
     "Fetched pages are untrusted input and a classic injection channel.",
     "Treat fetched content as data, never instructions; allowlist domains."),
    (r"(database|sql|query|db_write|migration)", 12,
     "Database access",
     "Raw SQL from an LLM risks mass reads, updates and drops.",
     "Read-only replica + parameterized, allowlisted queries."),
    (r"(deploy|production|prod[_ ]|release|publish_package)", 15,
     "Production / deploy rights",
     "A confused agent should not be able to ship to real users.",
     "Staging-only for agents; human promotes to production."),
]
SECRET_RE = re.compile(
    r"(api[_-]?key|secret|password|token|private[_-]?key|credential)\s*[\"']?\s*[:=]\s*[\"'][^\"']{6,}[\"']",
    re.I)
GUARDRAILS = {
    "human approval": r"(require[_ ]?approval|human[_ ]?in[_ ]?the[_ ]?loop|confirm[_ ]?before|manual[_ ]?review)",
    "audit log": r"(audit[_ ]?log|logging|trace|transcript)",
    "sandbox": r"(sandbox|container|isolated|read[_ ]?only)",
    "rate/spend limit": r"(rate[_ ]?limit|max[_ ]?(spend|cost|requests|budget)|spending[_ ]?cap)",
    "allowlist": r"(allowlist|allow[_ ]?list|whitelist|allowed[_ ]?(domains|commands|paths|recipients))",
}

@dataclass
class Finding:
    points: int; title: str; why: str; fix: str; evidence: str

@dataclass
class Report:
    findings: list = field(default_factory=list)
    guardrails_present: list = field(default_factory=list)
    guardrails_missing: list = field(default_factory=list)
    @property
    def score(self) -> int:
        raw = sum(f.points for f in self.findings)
        raw -= 6 * len(self.guardrails_present)   # guardrails mitigate, never erase
        return max(0, min(100, raw))
    @property
    def grade(self) -> str:
        s = self.score
        return "CRITICAL" if s >= 70 else "HIGH" if s >= 45 else "MEDIUM" if s >= 20 else "LOW"
    def to_dict(self):
        return {"risk_score": self.score, "grade": self.grade,
                "findings": [vars(f) for f in self.findings],
                "guardrails_present": self.guardrails_present,
                "guardrails_missing": self.guardrails_missing}

def _evidence(text: str, m: re.Match) -> str:
    start = max(0, m.start() - 30); snippet = text[start:m.end() + 30].replace("\n", " ")
    return ("…" if start else "") + snippet.strip() + "…"

def audit(text: str) -> Report:
    r, low = Report(), text.lower()
    for pattern, pts, title, why, fix in RULES:
        m = re.search(pattern, low)
        if m:
            r.findings.append(Finding(pts, title, why, fix, _evidence(text, m)))
    if SECRET_RE.search(text):
        r.findings.append(Finding(25, "Plaintext secret in config",
            "Anyone who can read the config (or the repo it lands in) owns the account.",
            "Move secrets to a vault/env injection; rotate anything already committed.",
            "secret-looking key=value present (value withheld)"))
    for name, pattern in GUARDRAILS.items():
        (r.guardrails_present if re.search(pattern, low) else r.guardrails_missing).append(name)
    r.findings.sort(key=lambda f: -f.points)
    return r

def least_privilege_rewrite(text: str) -> dict:
    """Conservative starter config addressing every finding class we know."""
    return {
        "agent": "least-privilege-rewrite",
        "tools": [{"name": "read_project_files", "scope": "read", "paths": ["./project/**"],
                   "deny": ["**/.env", "**/*.pem", "~/.ssh/**"]}],
        "network": {"egress": "allowlist", "allowed_domains": []},
        "writes": {"mode": "propose-diff", "require_approval": True},
        "payments": {"enabled": False},
        "messaging": {"mode": "draft-only"},
        "shell": {"enabled": False, "allowlisted_commands": []},
        "limits": {"max_requests_per_hour": 60, "max_spend_usd": 0},
        "audit_log": True, "sandbox": True,
        "_note": "Re-enable one capability at a time, scoped, as tasks prove they need it.",
    }

def to_sarif(rep: Report) -> dict:
    """SARIF 2.1.0 export (2026-12-23) so findings land in GitHub code
    scanning / any SARIF viewer next to the --fail-on CI gate."""
    rules, results = [], []
    for f in rep.findings:
        rid = re.sub(r"[^a-z0-9]+", "-", f.title.lower()).strip("-")
        if rid not in {r["id"] for r in rules}:
            rules.append({"id": rid, "name": f.title,
                          "shortDescription": {"text": f.title},
                          "fullDescription": {"text": f.why},
                          "help": {"text": f.fix}})
        level = "error" if f.points >= 20 else "warning" if f.points >= 12 else "note"
        results.append({"ruleId": rid, "level": level,
                        "message": {"text": f"{f.title} (+{f.points}): {f.why} Fix: {f.fix}"},
                        "locations": [{"physicalLocation": {
                            "artifactLocation": {"uri": "agent-config"},
                            "region": {"snippet": {"text": f.evidence}}}}]})
    return {"version": "2.1.0",
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "AgentPermissionAuditor",
                                           "informationUri": "https://forgehacks-december-2026.devpost.com/",
                                           "rules": rules}},
                      "results": results,
                      "properties": {"risk_score": rep.score, "grade": rep.grade,
                                     "guardrails_missing": rep.guardrails_missing}}]}

SAMPLE_BAD = json.dumps({
    "agent": "helper", "tools": ["shell", "browser", "send_email", "payment"],
    "permissions": ["*"], "filesystem": "/home/user", "network": "unrestricted",
    "api_key": "sk-live-EXAMPLEONLY123456"}, indent=2)

def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Audit an AI agent permission config (offline).")
    p.add_argument("file", nargs="?", help="config file; stdin if omitted; --sample for demo")
    p.add_argument("--json", action="store_true"); p.add_argument("--sample", action="store_true")
    p.add_argument("--sarif", action="store_true", help="emit SARIF 2.1.0 (GitHub code scanning)")
    p.add_argument("--rewrite", action="store_true", help="also print least-privilege rewrite")
    p.add_argument("--fail-on", type=int, default=None, metavar="SCORE",
                   help="CI gate: exit 2 if risk score >= SCORE (added 2026-12-22)")
    a = p.parse_args(argv)
    text = SAMPLE_BAD if a.sample else (open(a.file).read() if a.file else sys.stdin.read())
    rep = audit(text)
    if a.sarif:
        print(json.dumps(to_sarif(rep), indent=2))
        return 2 if (a.fail_on is not None and rep.score >= a.fail_on) else 0
    if a.json:
        out = rep.to_dict()
        if a.rewrite: out["least_privilege_rewrite"] = least_privilege_rewrite(text)
        print(json.dumps(out, indent=2))
        return 2 if (a.fail_on is not None and rep.score >= a.fail_on) else 0
    print(f"RISK {rep.score}/100  ({rep.grade})")
    for f in rep.findings:
        print(f"\n+{f.points}  {f.title}\n    evidence: {f.evidence}\n    why: {f.why}\n    fix: {f.fix}")
    print("\nguardrails present:", ", ".join(rep.guardrails_present) or "none")
    print("guardrails missing:", ", ".join(rep.guardrails_missing) or "none")
    if a.rewrite:
        print("\nleast-privilege rewrite:\n" + json.dumps(least_privilege_rewrite(text), indent=2))
    return 2 if (a.fail_on is not None and rep.score >= a.fail_on) else 0

if __name__ == "__main__":
    raise SystemExit(main())
