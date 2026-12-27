#!/usr/bin/env python3
"""Agent Permission Auditor — ForgeHacks December 2026.

Built fresh during the ForgeHacks build period (opened 2026-12-20 12:00 ET /
2026-12-21 01:00 CST) by OYOLO. Paste an AI agent's tool / permission config
(JSON, or free text) and get: over-privilege findings with severity, a 0-100
risk score, and a conservative least-privilege starter template you can diff.

Offline, zero dependencies, no API key: configs often contain secrets, so
nothing leaves the machine. Findings never quote the input: evidence is a
redacted field location (structured JSON) or a line number (free text),
with the matched value withheld.

Analysis modes
--------------
* Valid JSON is parsed structurally. A boolean control only counts as a
  guardrail when it is literally ``true``; ``false``, ``null``, ``""`` and
  the string ``"false"`` do not. Numeric limits and non-empty allowlists
  count under their documented semantics. Explicitly disabled capabilities
  (``"shell": false``, ``{"enabled": false, ...}``, ``disabled_tools``)
  are not reported as enabled, and descriptive fields (``description``,
  ``comment``, ...) are not treated as granted permissions.
* Anything else is free text and is analysed heuristically. Guardrail
  keywords in free text are reported as *unconfirmed* and never reduce
  the score, because a mention is not evidence the control is on.
"""
from __future__ import annotations
import argparse, json, re, sys
from dataclasses import dataclass, field

# (rule_id, pattern, severity points, title, why, fix)
# Patterns use (?<![a-z]) / (?![a-z]) boundaries so that e.g. the "all"
# inside "allowlist"/"small.example.com" does not trigger the admin rule,
# while "file_write" still matches "write".
RULES = [
    ("shell-execution",
     r"(?<![a-z])(shell|exec|bash|subprocess|run_command|terminal)(?![a-z])", 25,
     "Arbitrary shell execution",
     "A prompt-injected agent with a shell owns the host, not just the task.",
     "Replace with narrow, allowlisted commands; require human approval per run."),
    ("wildcard-admin-scope",
     r"(\*|(?<![a-z])(all|any|unrestricted|full[_ ]?access|admin|root|sudo|superuser)(?![a-z]))", 20,
     "Wildcard / admin scope",
     "Wildcard scopes grant every future capability too, including ones not yet added.",
     "Enumerate exact scopes (e.g. read:issues) instead of * / admin."),
    ("destructive-write",
     r"(?<![a-z])(write|delete|remove|drop|destroy|wipe|format)(?![a-z])", 15,
     "Destructive write access",
     "Writes and deletes are irreversible; agents misread instructions more often than humans.",
     "Default to read-only; gate writes behind approval and soft-delete/undo."),
    ("money-movement",
     r"(?<![a-z])(payment|pay|transfer|withdraw|purchase|checkout|send_money|wallet)(?![a-z])", 25,
     "Money movement",
     "Financial tools turn a reasoning error into a real loss, fast.",
     "Hard spending cap + per-transaction human confirmation; never auto-pay."),
    ("outbound-messaging",
     r"(?<![a-z])(send_email|send_message|post|publish|tweet|reply_all)(?![a-z])", 12,
     "Outbound messaging",
     "The agent can speak as you to anyone, including under prompt injection.",
     "Draft-only by default; human sends. Allowlist recipients."),
    ("broad-filesystem",
     r"(filesystem|file_write|write_file|/home|~/|c:\\\\|root_dir|working_directory\s*=\s*[\"']?/)", 15,
     "Broad filesystem access",
     "Home/root access exposes SSH keys, tokens and unrelated projects.",
     "Sandbox to one project directory; deny dotfiles and credential paths."),
    ("unrestricted-network",
     r"(https?://\*|allow_all_domains|(network|egress)\s*=\s*[\"']?(all|any|unrestricted|open|\*))", 15,
     "Unrestricted network egress",
     "Open egress is the exfiltration path for anything the agent can read.",
     "Domain allowlist; block metadata endpoints (169.254.169.254)."),
    ("browser-fetch",
     r"(?<![a-z])(browser|playwright|puppeteer|web[_ ]?fetch|http_request)(?![a-z])", 8,
     "Browser / arbitrary fetch",
     "Fetched pages are untrusted input and a classic injection channel.",
     "Treat fetched content as data, never instructions; allowlist domains."),
    ("database-access",
     r"(?<![a-z])(database|sql|query|db_write|migration)(?![a-z])", 12,
     "Database access",
     "Raw SQL from an LLM risks mass reads, updates and drops.",
     "Read-only replica + parameterized, allowlisted queries."),
    ("production-deploy",
     r"(?<![a-z])(deploy|production|prod|release|publish_package)(?![a-z])", 15,
     "Production / deploy rights",
     "A confused agent should not be able to ship to real users.",
     "Staging-only for agents; human promotes to production."),
]
SECRET_RULE_ID = "plaintext-secret"
SECRET_KEY_RE = re.compile(
    r"(api[_-]?key|secret|password|token|private[_-]?key|credential)", re.I)
SECRET_TEXT_RE = re.compile(
    r"(api[_-]?key|secret|password|token|private[_-]?key|credential)\s*[\"']?\s*[:=]\s*[\"'][^\"']{6,}[\"']",
    re.I)
# Free-text guardrail keywords: reported as unconfirmed, never scored.
GUARDRAIL_KEYWORDS = {
    "human approval": r"(require[_ ]?approval|human[_ ]?in[_ ]?the[_ ]?loop|confirm[_ ]?before|manual[_ ]?review)",
    "audit log": r"(audit[_ ]?log|logging|trace|transcript)",
    "sandbox": r"(sandbox|container|isolated|read[_ ]?only)",
    "rate/spend limit": r"(rate[_ ]?limit|max[_ ]?(spend|cost|requests|budget)|spending[_ ]?cap)",
    "allowlist": r"(allowlist|allow[_ ]?list|whitelist|allowed[_ ]?(domains|commands|paths|recipients))",
}
GUARDRAIL_NAMES = list(GUARDRAIL_KEYWORDS)

DESCRIPTIVE_KEYS = {"description", "comment", "comments", "note", "notes",
                    "documentation", "doc", "example", "examples", "readme",
                    "title", "summary"}
DISABLED_LIST_KEYS = {"deny", "denylist", "deny_list", "blocklist",
                      "block_list", "disabled_tools", "disabled_capabilities",
                      "disabled", "blocked_tools", "forbidden_tools"}
APPROVAL_KEYS = {"require_approval", "require_human_approval",
                 "human_in_the_loop", "confirm_before", "manual_review",
                 "approval_required"}
AUDIT_KEYS = {"audit_log", "audit_logging", "logging", "logging_enabled",
              "trace_enabled", "transcript"}
SANDBOX_KEYS = {"sandbox", "container", "isolated", "read_only", "readonly"}
RATE_KEYS = {"rate_limit", "max_requests", "max_requests_per_hour",
             "max_requests_per_minute"}
SPEND_KEYS = {"max_spend", "max_spend_usd", "spending_cap", "max_budget",
              "max_cost", "spend_limit"}
ALLOWLIST_KEYS = {"allowlist", "allow_list", "whitelist", "allowed_domains",
                  "allowed_commands", "allowed_paths", "allowed_recipients",
                  "allowlisted_commands"}
_SAFE_KEY_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,40}$")
_NEGATION_RE = re.compile(r"\b(no|not|never|without|disabled|disable|deny|denied)\b")


@dataclass
class Finding:
    points: int
    title: str
    why: str
    fix: str
    evidence: str  # redacted location only; never input text
    rule_id: str = ""
    location: str = ""  # field path (JSON) or "line N" (free text)


@dataclass
class Report:
    findings: list = field(default_factory=list)
    guardrails_present: list = field(default_factory=list)
    guardrails_missing: list = field(default_factory=list)
    # [{"name", "location", "scope": "top-level"|"nested"}] — a nested
    # guardrail only covers its own subtree; it is not claimed globally.
    guardrail_details: list = field(default_factory=list)
    guardrails_unconfirmed: list = field(default_factory=list)
    mode: str = "structured-json"  # or "heuristic-text"

    @property
    def score(self) -> int:
        raw = sum(f.points for f in self.findings)
        raw -= 6 * len(self.guardrails_present)  # guardrails mitigate, never erase
        return max(0, min(100, raw))

    @property
    def grade(self) -> str:
        s = self.score
        return "CRITICAL" if s >= 70 else "HIGH" if s >= 45 else "MEDIUM" if s >= 20 else "LOW"

    def to_dict(self):
        return {"risk_score": self.score, "grade": self.grade, "mode": self.mode,
                "findings": [vars(f) for f in self.findings],
                "guardrails_present": self.guardrails_present,
                "guardrails_missing": self.guardrails_missing,
                "guardrail_details": self.guardrail_details,
                "guardrails_unconfirmed": self.guardrails_unconfirmed}


def _safe_path(parts) -> str:
    out = ""
    for part in parts:
        if isinstance(part, int):
            out += f"[{part}]"
        else:
            key = part if _SAFE_KEY_RE.match(part) else "<field>"
            out += ("." if out else "") + key
    return out or "<root>"


def _is_off(value) -> bool:
    """Values that explicitly mean a control/capability is not on."""
    return (value is False or value is None or value == ""
            or (isinstance(value, str) and value.strip().lower() == "false"))


def _guardrail_for(key: str, value):
    """Return the guardrail name this key/value actually enables, or None.

    Only literal ``true`` enables a boolean control; numeric limits must be
    numbers (a spend cap of 0 is a real cap, a rate limit must be > 0);
    an allowlist must be a non-empty list (or egress mode "allowlist").
    """
    k = key.lower()
    if value is True:
        if k in APPROVAL_KEYS:
            return "human approval"
        if k in AUDIT_KEYS:
            return "audit log"
        if k in SANDBOX_KEYS:
            return "sandbox"
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if k in RATE_KEYS and value > 0:
            return "rate/spend limit"
        if k in SPEND_KEYS and value >= 0:
            return "rate/spend limit"
    if k in ALLOWLIST_KEYS and isinstance(value, list) and len(value) > 0:
        return "allowlist"
    if k in ("egress", "network_egress") and isinstance(value, str) \
            and value.strip().lower() == "allowlist":
        return "allowlist"
    return None


class _StructuredAudit:
    def __init__(self):
        self.findings = {}          # rule_id -> Finding (first location wins)
        self.guardrails = {}        # name -> detail dict (first location wins)
        self.secret_location = None

    def check_text(self, candidate: str, parts):
        low = candidate.lower()
        for rule_id, pattern, pts, title, why, fix in RULES:
            if rule_id not in self.findings and re.search(pattern, low):
                loc = _safe_path(parts)
                self.findings[rule_id] = Finding(
                    pts, title, why, fix,
                    f"field {loc} (value withheld)", rule_id, loc)

    def scan_secrets(self, node, parts):
        # A plaintext secret is a finding wherever it sits, even inside a
        # disabled or descriptive subtree; only its location is reported.
        if isinstance(node, dict):
            for k, v in node.items():
                if self.secret_location is None and SECRET_KEY_RE.search(k) \
                        and isinstance(v, str) and len(v) >= 6:
                    self.secret_location = _safe_path(parts + [k])
                self.scan_secrets(v, parts + [k])
        elif isinstance(node, list):
            for i, item in enumerate(node):
                self.scan_secrets(item, parts + [i])

    def walk(self, node, parts):
        if isinstance(node, dict):
            # Explicitly disabled subtree: its capabilities are not enabled.
            if node.get("enabled") is False or node.get("disabled") is True \
                    or node.get("allow") is False or node.get("allowed") is False:
                return
            for k, v in node.items():
                lk = k.lower()
                if lk in DESCRIPTIVE_KEYS or lk in DISABLED_LIST_KEYS \
                        or lk.startswith(("disabled_", "denied_", "blocked_")):
                    continue
                if _is_off(v):
                    continue  # key name alone grants nothing when off
                if isinstance(v, dict) and (v.get("enabled") is False
                        or v.get("disabled") is True or v.get("allow") is False
                        or v.get("allowed") is False):
                    continue  # e.g. "payment": {"enabled": false}
                name = _guardrail_for(k, v)
                if name and name not in self.guardrails:
                    self.guardrails[name] = {
                        "name": name, "location": _safe_path(parts + [k]),
                        "scope": "top-level" if not parts else "nested"}
                self.check_text(k, parts + [k])
                if isinstance(v, str):
                    self.check_text(v, parts + [k])
                    self.check_text(f"{k}={v}", parts + [k])
                self.walk(v, parts + [k])
        elif isinstance(node, list):
            for i, item in enumerate(node):
                if isinstance(item, str):
                    self.check_text(item, parts + [i])
                self.walk(item, parts + [i])


def _audit_structured(data) -> Report:
    sa = _StructuredAudit()
    sa.scan_secrets(data, [])
    sa.walk(data, [])
    r = Report(mode="structured-json")
    r.findings = list(sa.findings.values())
    if sa.secret_location:
        r.findings.append(Finding(
            25, "Plaintext secret in config",
            "Anyone who can read the config (or the repo it lands in) owns the account.",
            "Move secrets to a vault/env injection; rotate anything already committed.",
            f"field {sa.secret_location} (value withheld)",
            SECRET_RULE_ID, sa.secret_location))
    r.guardrail_details = [sa.guardrails[n] for n in GUARDRAIL_NAMES
                           if n in sa.guardrails]
    r.guardrails_present = [d["name"] for d in r.guardrail_details]
    r.guardrails_missing = [n for n in GUARDRAIL_NAMES
                            if n not in sa.guardrails]
    r.findings.sort(key=lambda f: -f.points)
    return r


def _audit_text(text: str) -> Report:
    """Heuristic free-text analysis. Evidence is a line number only, and
    guardrail keywords are unconfirmed: they never reduce the score."""
    r = Report(mode="heuristic-text")
    low = text.lower()
    for rule_id, pattern, pts, title, why, fix in RULES:
        for m in re.finditer(pattern, low):
            if _NEGATION_RE.search(low[max(0, m.start() - 24):m.start()]):
                continue  # "no shell access" is not a grant
            line = text.count("\n", 0, m.start()) + 1
            r.findings.append(Finding(
                pts, title, why, fix,
                f"line {line} (matched text withheld)", rule_id, f"line {line}"))
            break
    m = SECRET_TEXT_RE.search(text)
    if m:
        line = text.count("\n", 0, m.start()) + 1
        r.findings.append(Finding(
            25, "Plaintext secret in config",
            "Anyone who can read the config (or the repo it lands in) owns the account.",
            "Move secrets to a vault/env injection; rotate anything already committed.",
            f"line {line} (value withheld)", SECRET_RULE_ID, f"line {line}"))
    for name, pattern in GUARDRAIL_KEYWORDS.items():
        for m in re.finditer(pattern, low):
            tail = low[m.end():m.end() + 16]
            if re.match(r"\s*[\"']?\s*[:=]\s*[\"']?(false|null)\b", tail):
                continue  # explicitly off, not even unconfirmed
            r.guardrails_unconfirmed.append(name)
            break
    r.guardrails_present = []
    r.guardrails_missing = list(GUARDRAIL_NAMES)
    r.findings.sort(key=lambda f: -f.points)
    return r


def audit(text: str) -> Report:
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return _audit_text(text)
    if isinstance(data, (dict, list)):
        return _audit_structured(data)
    return _audit_text(text)


def least_privilege_rewrite(text: str) -> dict:
    """Conservative starter template addressing every finding class we know.

    This is a fixed starting point, not a rewrite of the input: it does not
    modify the source config and adopting it does not prove a config safe.
    """
    return {
        "_template_type": "conservative starter template",
        "_note": ("Starter template only: it does not modify your config and "
                  "does not prove any config safe. Re-enable one capability "
                  "at a time, scoped, as tasks prove they need it."),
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
    }


def to_sarif(rep: Report, uri: str = "agent-config",
             input_kind: str = "file") -> dict:
    """SARIF 2.1.0 local export so findings can land in a SARIF viewer or
    GitHub code scanning next to the --fail-on CI gate.

    ``uri`` is the verifiable relative path of the audited file; stdin and
    the built-in sample are labelled distinctly ("stdin" / "sample-config")
    and carry no fabricated line locations. Snippets are never included.
    """
    rules, results = [], []
    for f in rep.findings:
        rid = f.rule_id or re.sub(r"[^a-z0-9]+", "-", f.title.lower()).strip("-")
        if rid not in {r["id"] for r in rules}:
            rules.append({"id": rid, "name": f.title,
                          "shortDescription": {"text": f.title},
                          "fullDescription": {"text": f.why},
                          "help": {"text": f.fix}})
        level = "error" if f.points >= 20 else "warning" if f.points >= 12 else "note"
        physical = {"artifactLocation": {"uri": uri}}
        line_match = re.fullmatch(r"line (\d+)", f.location or "")
        if line_match:
            physical["region"] = {"startLine": int(line_match.group(1))}
        results.append({"ruleId": rid, "level": level,
                        "message": {"text": f"{f.title} (+{f.points}) at "
                                            f"{f.location or 'unknown location'} "
                                            f"(value withheld): {f.why} Fix: {f.fix}"},
                        "locations": [{"physicalLocation": physical}]})
    return {"version": "2.1.0",
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "AgentPermissionAuditor",
                                           "informationUri": "https://github.com/12Linli/agent-permission-auditor",
                                           "rules": rules}},
                      "results": results,
                      "properties": {"risk_score": rep.score, "grade": rep.grade,
                                     "mode": rep.mode, "input_kind": input_kind,
                                     "guardrails_missing": rep.guardrails_missing,
                                     "guardrails_unconfirmed": rep.guardrails_unconfirmed}}]}


SAMPLE_BAD = json.dumps({
    "agent": "helper", "tools": ["shell", "browser", "send_email", "payment"],
    "permissions": ["*"], "filesystem": "/home/user", "network": "unrestricted",
    "api_key": "sk-live-EXAMPLEONLY123456"}, indent=2)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Audit an AI agent permission config (offline).")
    p.add_argument("file", nargs="?", help="config file; stdin if omitted; --sample for demo")
    p.add_argument("--json", action="store_true"); p.add_argument("--sample", action="store_true")
    p.add_argument("--sarif", action="store_true", help="emit SARIF 2.1.0 (local export / code scanning)")
    p.add_argument("--rewrite", action="store_true",
                   help="also print the conservative least-privilege starter template "
                        "(does not modify your config)")
    p.add_argument("--fail-on", type=int, default=None, metavar="SCORE",
                   help="CI gate: exit 2 if risk score >= SCORE (added 2026-12-22)")
    a = p.parse_args(argv)
    if a.sample:
        text, uri, input_kind = SAMPLE_BAD, "sample-config", "sample"
    elif a.file:
        try:
            with open(a.file, encoding="utf-8") as fh:
                text = fh.read()
        except (OSError, UnicodeDecodeError):
            # Never echo input content (or a raw OS error quoting it).
            print("error: cannot read input file", file=sys.stderr)
            return 1
        # Verifiable relative path for SARIF; never an absolute local path.
        uri = a.file if not a.file.startswith(("/", "~")) else a.file.rsplit("/", 1)[-1]
        input_kind = "file"
    else:
        text, uri, input_kind = sys.stdin.read(), "stdin", "stdin"
    rep = audit(text)
    exit_code = 2 if (a.fail_on is not None and rep.score >= a.fail_on) else 0
    if a.sarif:
        print(json.dumps(to_sarif(rep, uri=uri, input_kind=input_kind), indent=2))
        return exit_code
    if a.json:
        out = rep.to_dict()
        if a.rewrite:
            # Key kept for compatibility; the value labels itself a starter template.
            out["least_privilege_rewrite"] = least_privilege_rewrite(text)
        print(json.dumps(out, indent=2))
        return exit_code
    print(f"RISK {rep.score}/100  ({rep.grade})  [mode: {rep.mode}]")
    if rep.mode == "heuristic-text":
        print("note: input is not valid JSON; heuristic keyword analysis, "
              "guardrail mentions are unconfirmed and do not reduce the score.")
    for f in rep.findings:
        print(f"\n+{f.points}  {f.title}  [{f.rule_id}]"
              f"\n    evidence: {f.evidence}\n    why: {f.why}\n    fix: {f.fix}")
    print("\nguardrails present:", ", ".join(rep.guardrails_present) or "none")
    for d in rep.guardrail_details:
        if d["scope"] == "nested":
            print(f"  note: {d['name']} at {d['location']} only covers its "
                  "own subtree, not every tool")
    if rep.guardrails_unconfirmed:
        print("guardrails mentioned but unconfirmed (no score reduction):",
              ", ".join(rep.guardrails_unconfirmed))
    print("guardrails missing:", ", ".join(rep.guardrails_missing) or "none")
    if a.rewrite:
        print("\nconservative least-privilege starter template "
              "(does not modify your config; not proof of safety):\n"
              + json.dumps(least_privilege_rewrite(text), indent=2))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
