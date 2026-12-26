# Agent Permission Auditor

Paste an AI agent's tool/permission config and get over-privilege findings,
a risk score, and a least-privilege rewrite. Built by OYOLO (solo) for
ForgeHacks December 2026 (AI + Cybersecurity), written 2026-12-21 inside the
official build period (opened 2026-12-20 12:00 ET).

## Problem

Everyone is wiring AI agents to shells, inboxes, browsers and payment tools —
usually with wildcard permissions and no guardrails. One prompt injection
later, the agent is not just wrong, it is *armed*. Reviewing an agent config
for over-privilege is a security skill most builders have never practiced.

## Features

Paste a config (JSON or free text) and get:

1. **Over-privilege findings** — arbitrary shell execution, wildcard/admin
   scopes, destructive writes, money movement, outbound messaging, broad
   filesystem access, unrestricted network egress, browser/arbitrary fetch,
   raw database/SQL access, production/deploy rights, and plaintext secrets.
   Each finding shows the evidence snippet, why it is dangerous, and the fix.
2. **A 0–100 risk score + grade** (`LOW` / `MEDIUM` / `HIGH` / `CRITICAL`),
   reduced by guardrails already present (human approval, audit log,
   sandbox/read-only, rate/spend limits, allowlists) — mitigated, never
   erased.
3. **A least-privilege rewrite** (`--rewrite`) you can diff against your
   config and re-enable capabilities one scoped step at a time.
4. **CI gate and code-scanning export**: `--fail-on SCORE` exits 2 at/above
   the threshold; `--sarif` emits SARIF 2.1.0 for GitHub code scanning;
   `--json` for tooling.

## Privacy by design

Configs contain secrets, so the auditor is **offline and zero-dependency**:
the single-file HTML demo runs entirely in the browser; the Python CLI never
touches the network. Secrets found are reported by location only — values
are never echoed (covered by a test).

## Quick start

Requires Python 3.10+ (standard library only), or just a browser.

```bash
# Browser demo: open index.html (no server needed)

# CLI demo with a deliberately over-privileged sample config
python3 auditor.py --sample

# Audit your own config, with least-privilege rewrite
python3 auditor.py config.json --rewrite

# Pipe in, JSON out; CI gate; SARIF export
cat config.json | python3 auditor.py --json
python3 auditor.py config.json --fail-on 45   # exit 2 if score >= 45
python3 auditor.py config.json --sarif
```

The sample config scores `RISK 100/100 (CRITICAL)`; `--fail-on 45` on it
exits 2 (both verified locally, see Tests).

## Tests

```bash
python3 -m unittest -v
```

8 tests in `test_auditor.py`: sample config is critical, secret values are
never echoed, read-only config is low, guardrails mitigate but do not erase,
rewrite disables dangerous capabilities, empty config, `--fail-on` CI gate,
and SARIF export.

Verified 2026-12-26 on Python 3.12.3: **8 tests ran, OK**
(`python3 -m unittest discover -v`).

## Limitations

- Rule-based pattern matching, not a formal verifier: it catches
  known-dangerous capability classes and missing guardrails, and cannot
  prove a config safe. A `LOW` score means "no known red flags", not
  "secure".
- It reads config text, not runtime behaviour: permissions granted elsewhere
  (IAM policies, API-key scopes, OS users) are invisible to it.
- Keyword patterns can both miss renamed capabilities and flag harmless
  mentions (e.g. a comment saying "no shell access"). Read each finding's
  evidence before acting on it.

## Links

- Repository: https://github.com/12Linli/agent-permission-auditor

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 OYOLO.
