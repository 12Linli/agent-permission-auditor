import contextlib, io, json, unittest
from auditor import audit, least_privilege_rewrite, main, to_sarif, SAMPLE_BAD

class TestAuditor(unittest.TestCase):
    def test_sample_is_critical(self):
        r = audit(SAMPLE_BAD)
        self.assertGreaterEqual(r.score, 70)
        titles = [f.title for f in r.findings]
        for t in ["Arbitrary shell execution", "Money movement", "Plaintext secret in config"]:
            self.assertIn(t, titles)
    def test_secret_value_never_echoed(self):
        blob = json.dumps(audit(SAMPLE_BAD).to_dict())
        self.assertNotIn("sk-live-EXAMPLEONLY123456", blob)
    def test_readonly_config_is_low(self):
        cfg = json.dumps({"tools": ["read_project_files"], "scope": "read",
                          "sandbox": True, "audit_log": True,
                          "allowlist": ["docs.example.com"],
                          "require_approval": True, "rate_limit": 60})
        r = audit(cfg)
        self.assertEqual(r.grade, "LOW")
        self.assertEqual(r.guardrails_missing, [])
    def test_guardrails_mitigate_but_do_not_erase(self):
        bare = audit('{"tools":["shell"]}')
        guarded = audit('{"tools":["shell"],"require_approval":true,"audit_log":true,"sandbox":true}')
        self.assertLess(guarded.score, bare.score)
        self.assertGreater(guarded.score, 0)
    def test_rewrite_disables_dangerous_caps(self):
        rw = least_privilege_rewrite(SAMPLE_BAD)
        self.assertFalse(rw["payments"]["enabled"])
        self.assertFalse(rw["shell"]["enabled"])
        self.assertTrue(rw["writes"]["require_approval"])
    def test_empty_config(self):
        r = audit("{}")
        self.assertEqual(r.score, 0)
        self.assertEqual(len(r.guardrails_missing), 5)
    def test_fail_on_ci_gate(self):  # added 2026-12-22
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["--sample", "--json", "--fail-on", "45"]), 2)
            self.assertEqual(main(["--sample", "--json", "--fail-on", "101"]), 0)
            self.assertEqual(main(["--sample"]), 0)

    def test_sarif_export(self):  # added 2026-12-23
        doc = to_sarif(audit(SAMPLE_BAD))
        assert doc["version"] == "2.1.0"
        run = doc["runs"][0]
        assert run["tool"]["driver"]["name"] == "AgentPermissionAuditor"
        assert run["results"] and all(r["level"] in ("error", "warning", "note") for r in run["results"])
        assert "<redacted>" not in json.dumps(doc)  # secret still withheld in SARIF
        with contextlib.redirect_stdout(io.StringIO()) as buf:
            self.assertEqual(main(["--sample", "--sarif", "--fail-on", "45"]), 2)
        self.assertEqual(json.loads(buf.getvalue())["version"], "2.1.0")

if __name__ == "__main__":
    unittest.main()
