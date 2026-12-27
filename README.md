# Agent Permission Auditor

Paste an AI agent's tool/permission config and get over-privilege findings,
a risk score, and a conservative least-privilege starter template.
Built by OYOLO (solo) for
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
   Each finding shows a stable rule ID, a redacted field location (never
   quoted input), why it is dangerous, and the fix.
2. **A 0–100 risk score + grade** (`LOW` / `MEDIUM` / `HIGH` / `CRITICAL`),
   reduced by guardrails already present (human approval, audit log,
   sandbox/read-only, rate/spend limits, allowlists) — mitigated, never
   erased.
3. **A conservative starter template** (`--rewrite`) you can diff against
   your config and re-enable capabilities one scoped step at a time. It is
   a fixed starting point: it does not modify your config and adopting it
   does not prove a config safe.
4. **CI gate and code-scanning export**: `--fail-on SCORE` exits 2 at/above
   the threshold; `--sarif` emits SARIF 2.1.0 for GitHub code scanning;
   `--json` for tooling.

## Privacy by design

Configs contain secrets, so the auditor is **offline and zero-dependency**:
the single-file HTML demo runs entirely in the browser; the Python CLI never
touches the network. No output quotes your input: findings, errors, JSON,
SARIF and the web report carry only a rule ID and a redacted field
location (or a line number for free text), with values withheld — covered
by tests using fictional markers.

## How the score is decided

- **Valid JSON is parsed structurally.** A boolean guardrail
  (`require_approval`, `audit_log`, `sandbox`, ...) only counts when it is
  literally `true`; `false`, `null`, `""` and the string `"false"` score
  exactly like omitting it. Numeric limits (`rate_limit: 60`,
  `max_spend_usd: 0`) and non-empty allowlists count under those
  semantics. Explicitly disabled capabilities (`"shell": false`,
  `{"enabled": false, ...}`, `disabled_tools`) and descriptive fields
  (`description`, `comment`) are not reported as granted permissions, and
  the `all` inside `allowlist` or `small.example.com` does not trigger
  the admin rule. A guardrail nested inside one tool is reported with
  its location and scope — it only covers that subtree, not every tool.
- **Anything else is free text**, analysed heuristically and labelled
  `heuristic-text`. Guardrail keywords there are reported as
  *unconfirmed* and never reduce the score: a mention is not evidence
  the control is on.

## Quick start

Requires Python 3.10+ (standard library only), or just a browser.

```bash
# Browser demo: open index.html (no server needed)

# CLI demo with a deliberately over-privileged sample config
python3 auditor.py --sample

# Audit your own config, with the starter template
python3 auditor.py config.json --rewrite

# Pipe in, JSON out; CI gate; SARIF export
cat config.json | python3 auditor.py --json
python3 auditor.py config.json --fail-on 45   # exit 2 if score >= 45
python3 auditor.py config.json --sarif
```

The sample config scores `RISK 100/100 (CRITICAL)`; `--fail-on 45` on it
exits 2 (both verified locally, see Tests). `--fail-on SCORE` exits 2
when the score is at or above the threshold, 0 below it. SARIF output
uses the audited file's relative path; stdin and `--sample` are labelled
`stdin` / `sample-config` with no fabricated line numbers — it is a
local export for SARIF viewers / code scanning, not a guarantee of
precise code-scanning locations inside a config file.

### GitHub Actions example

Gate your own agent config in CI (no secrets needed; the config path is
yours to choose):

```yaml
name: Agent permission audit
on: [push, pull_request]
permissions:
  contents: read
jobs:
  audit:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Audit agent config (fails at score >= 45)
        run: python auditor.py agent-config.json --fail-on 45
```

## Tests

```bash
python3 -m unittest -v
```

22 tests in `test_auditor.py`: the original 8 (sample config is critical,
secret values are never echoed, read-only config is low, guardrails
mitigate but do not erase, rewrite disables dangerous capabilities, empty
config, `--fail-on` CI gate, SARIF export) plus regressions for switch
values (`false` scores like omitted, only `true` helps), disabled
capabilities, allowlist false positives, descriptive fields, nested
guardrail scope, heuristic free text, output privacy across text/JSON/
SARIF/errors, SARIF path labelling, `--fail-on` at exactly the threshold,
and a Node `vm` test that executes `index.html`'s script against the
same fictional fixtures as the CLI and compares rule IDs, scores, grades,
guardrails and redacted evidence.

```bash
python3 -m unittest discover -v
python3 auditor.py --sample
python3 auditor.py --sample --json
python3 auditor.py --sample --sarif
```

CI (`.github/workflows/test.yml`) runs the suite on Python 3.10/3.12
with Node for the web-consistency test, scanning only fictional
fixtures.

## Limitations

- Rule-based pattern matching, not a formal verifier: it catches
  known-dangerous capability classes and missing guardrails, and cannot
  prove a config safe. A `LOW` score means "no known red flags", not
  "secure".
- It reads config text, not runtime behaviour: permissions granted elsewhere
  (IAM policies, API-key scopes, OS users) are invisible to it.
- Keyword patterns can both miss renamed capabilities (false negatives:
  a tool called `runner` with host access) and flag harmless structured
  mentions (false positives: `"filesystem": "./project"`). Descriptive
  fields and explicit disables are excluded, but other naming is taken
  at face value. Read each finding's location before acting on it.
- Guardrail credit is presence-based: `require_approval: true` in a
  config does not prove the runtime actually asks, and a nested
  guardrail only covers its subtree. Runtime permission checks, IAM
  policies, API-key scopes and OS users are outside what a static
  config review can see.

## Links

- Repository: https://github.com/12Linli/agent-permission-auditor

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 OYOLO.
