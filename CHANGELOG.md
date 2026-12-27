# Changelog

## Unreleased

- Structured JSON analysis: a boolean guardrail only counts when it is
  literally `true` (`false`, `null`, `""` and `"false"` no longer reduce
  the score); numeric limits and non-empty allowlists count under defined
  semantics; explicitly disabled capabilities and descriptive fields are
  no longer reported as enabled permissions; the `all` inside
  `allowlist`/`small.example.com` no longer triggers the admin rule.
- Output privacy: findings carry a stable rule ID and a redacted field
  location (or line number for free text) instead of quoted input, across
  text, JSON, SARIF, the web page and error output.
- Free-text input is labelled heuristic; guardrail keywords there are
  reported as unconfirmed and never reduce the score. Nested guardrails
  are reported with their location and scope instead of as global.
- `--rewrite` is labelled a conservative starter template: it does not
  modify the source config and does not prove a config safe.
- SARIF export uses the verifiable relative path for files and labels
  stdin/sample input distinctly, with no snippets or fabricated lines.
- Web page mirrors the CLI logic and renders with text-only DOM APIs; a
  Node `vm` consistency test runs both against shared fictional fixtures.
- CI workflow (`.github/workflows/test.yml`) runs the test suite on
  Python 3.10/3.12. Tests grew from 8 to 22, original 8 retained.
