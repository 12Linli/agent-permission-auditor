# Agent Permission Auditor

**ForgeHacks December 2026** (AI + Cybersecurity). Built fresh during the
official build period, which opened 2026-12-20 12:00 ET (2026-12-21 01:00
CST); this code was written 2026-12-21, inside that window. Author: OYOLO (solo).

## Problem
Everyone is wiring AI agents to shells, inboxes, browsers and payment tools —
usually with wildcard permissions and no guardrails. One prompt injection
later, the agent is not just wrong, it is *armed*. Reviewing an agent config
for over-privilege is a security skill most builders have never practiced.

## What it does
Paste an agent's tool/permission config (JSON or free text) and get:
1. **Over-privilege findings** — shell access, wildcard/admin scopes,
   destructive writes, money movement, outbound messaging, broad filesystem,
   open egress, raw SQL, production rights, plaintext secrets. Each finding
   shows the evidence snippet, why it is dangerous, and the fix.
2. **A 0–100 risk score + grade**, reduced by guardrails already present
   (human approval, audit log, sandbox, limits, allowlists) — mitigated,
   never erased.
3. **A least-privilege rewrite** you can diff against your config and
   re-enable capabilities one scoped step at a time.

## Privacy by design
Configs contain secrets, so the auditor is **offline and zero-dependency**:
single-file HTML runs entirely in the browser; the Python CLI never touches
the network. Secrets found are reported by location only — values are never
echoed (covered by a test).

## Run it
- Browser: open `index.html` (no server needed).
- CLI: `python3 auditor.py --sample` · CI gate: `--fail-on 45` exits 2 at/above threshold · `python3 auditor.py config.json --rewrite` ·
  `cat config.json | python3 auditor.py --json`
- SARIF export: `--sarif` (GitHub code scanning) · Tests: `python3 -m unittest -v` (8 tests)

## Honest limits
Rule-based, not a formal verifier: it catches known-dangerous capability
classes and missing guardrails, it cannot prove a config safe. A LOW score
means "no known red flags", not "secure".
