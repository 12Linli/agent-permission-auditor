import contextlib, io, json, os, re, shutil, subprocess, tempfile, unittest
from unittest import mock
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

class TestSwitchValuesAndFalsePositives(unittest.TestCase):
    """04A regressions: only an actually-on control may reduce the score."""

    def test_false_guardrail_scores_like_omitted_only_true_helps(self):
        omitted = audit('{"tools":["shell"]}')
        off = audit('{"tools":["shell"],"require_approval":false}')
        on = audit('{"tools":["shell"],"require_approval":true}')
        self.assertEqual(omitted.score, 25)
        self.assertEqual(off.score, omitted.score)
        self.assertEqual(off.guardrails_present, [])
        self.assertLess(on.score, omitted.score)

    def test_off_values_never_enable_a_guardrail(self):
        for value in ["false", "null", '""', '"false"', '"FALSE"']:
            r = audit('{"tools":["shell"],"require_approval":%s,'
                      '"audit_log":%s,"sandbox":%s}' % (value, value, value))
            self.assertEqual(r.guardrails_present, [], value)
            self.assertEqual(r.score, 25, value)

    def test_numeric_and_list_guardrails_need_valid_values(self):
        r = audit(json.dumps({"rate_limit": 0, "allowlist": [],
                              "max_spend_usd": "0"}))
        self.assertEqual(r.guardrails_present, [])
        r = audit(json.dumps({"rate_limit": 60, "max_spend_usd": 0,
                              "allowlist": ["docs.example.com"]}))
        self.assertIn("rate/spend limit", r.guardrails_present)
        self.assertIn("allowlist", r.guardrails_present)

    def test_explicitly_disabled_capabilities_are_not_enabled(self):
        for cfg in ['{"shell":false,"payment":false}',
                    '{"shell":{"enabled":false},"payment":{"enabled":false}}',
                    '{"disabled_tools":["shell","payment"]}',
                    '{"tools":[{"name":"shell","enabled":false}]}']:
            r = audit(cfg)
            self.assertEqual(r.findings, [], cfg)
            self.assertEqual(r.score, 0, cfg)

    def test_allowlist_all_substring_is_not_admin(self):
        r = audit('{"allowlist":["small.example.com","docs.example.com"]}')
        self.assertNotIn("wildcard-admin-scope",
                         [f.rule_id for f in r.findings])
        self.assertEqual(r.score, 0)
        # A real wildcard inside an allowlist is still a wildcard.
        r = audit('{"allowed_domains":["*"]}')
        self.assertIn("wildcard-admin-scope", [f.rule_id for f in r.findings])

    def test_descriptive_fields_are_not_permissions(self):
        r = audit('{"description":"no shell access, no payment tools",'
                  '"comment":"admin root sudo mentioned for context"}')
        self.assertEqual(r.findings, [])
        self.assertEqual(r.score, 0)

    def test_nested_guardrail_is_scoped_not_global(self):
        r = audit('{"tools":[{"name":"shell","require_approval":true}]}')
        self.assertEqual(r.guardrail_details,
                         [{"name": "human approval",
                           "location": "tools[0].require_approval",
                           "scope": "nested"}])
        self.assertIn("human approval", r.guardrails_present)

    def test_free_text_is_heuristic_and_keywords_do_not_deduct(self):
        r = audit("tools: shell\nrequire_approval and audit_log are mentioned")
        self.assertEqual(r.mode, "heuristic-text")
        self.assertEqual(r.score, 25)  # mentions never reduce the score
        self.assertEqual(r.guardrails_present, [])
        self.assertIn("human approval", r.guardrails_unconfirmed)
        r = audit("require_approval: false\ntools: shell")
        self.assertNotIn("human approval", r.guardrails_unconfirmed)
        r = audit("this agent has no shell access")
        self.assertEqual(r.findings, [])


class TestOutputPrivacyAndExports(unittest.TestCase):
    """04B regressions: fictional markers must never appear in any output."""

    CFG = json.dumps({"tools": ["shell"],
                      "api_key": "FICTIONAL-SECRET-123456",
                      "marker_field": "FICTIONAL-MARKER-456"})

    def test_no_input_text_in_text_json_or_sarif(self):
        rep = audit(self.CFG)
        blobs = [json.dumps(rep.to_dict()), json.dumps(to_sarif(rep))]
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "agent.json")
            with open(path, "w") as fh:
                fh.write(self.CFG)
            for args in [[path], [path, "--json"], [path, "--sarif"],
                         [path, "--rewrite"]]:
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), \
                        contextlib.redirect_stderr(err):
                    self.assertEqual(main(args), 0)
                blobs += [out.getvalue(), err.getvalue()]
        for blob in blobs:
            self.assertNotIn("FICTIONAL-SECRET-123456", blob)
            self.assertNotIn("FICTIONAL-MARKER-456", blob)
        # Evidence is a redacted location, with a stable rule ID.
        shell = [f for f in rep.findings if f.rule_id == "shell-execution"][0]
        self.assertEqual(shell.evidence, "field tools[0] (value withheld)")

    def test_unreadable_file_error_is_sanitised(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(main(["/nonexistent/FICTIONAL-MARKER.json"]), 1)
        self.assertNotIn("FICTIONAL-MARKER", err.getvalue())

    def test_rewrite_is_labelled_starter_template(self):
        rw = least_privilege_rewrite(self.CFG)
        self.assertEqual(rw["_template_type"], "conservative starter template")
        self.assertIn("does not modify your config", rw["_note"])
        self.assertIn("does not prove", rw["_note"])

    def test_sarif_paths_distinguish_file_stdin_and_sample(self):
        doc = to_sarif(audit(self.CFG), uri="configs/agent.json")
        loc = doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
        self.assertEqual(loc["artifactLocation"]["uri"], "configs/agent.json")
        self.assertNotIn("snippet", json.dumps(doc))
        self.assertNotIn("region", loc)  # no fabricated line for JSON fields
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main(["--sample", "--sarif"])
        doc = json.loads(out.getvalue())
        uris = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                for r in doc["runs"][0]["results"]}
        self.assertEqual(uris, {"sample-config"})
        self.assertEqual(doc["runs"][0]["properties"]["input_kind"], "sample")
        out = io.StringIO()
        with mock.patch("sys.stdin", io.StringIO(self.CFG)), \
                contextlib.redirect_stdout(out):
            main(["--sarif"])
        doc = json.loads(out.getvalue())
        uris = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                for r in doc["runs"][0]["results"]}
        self.assertEqual(uris, {"stdin"})
        self.assertEqual(doc["runs"][0]["properties"]["input_kind"], "stdin")

    def test_fail_on_exit_code_at_and_below_threshold(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "agent.json")
            with open(path, "w") as fh:
                fh.write('{"tools":["shell"]}')  # score exactly 25
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main([path, "--fail-on", "25"]), 2)
                self.assertEqual(main([path, "--fail-on", "26"]), 0)


# Shared fictional fixtures: the web page must agree with the CLI exactly.
WEB_FIXTURES = [
    SAMPLE_BAD,
    '{"tools":["shell"]}',
    '{"tools":["shell"],"require_approval":true}',
    '{"tools":["shell"],"require_approval":false}',
    '{"tools":["shell"],"require_approval":"false","sandbox":null}',
    '{"shell":false,"payment":{"enabled":false}}',
    '{"allowlist":["small.example.com"],"rate_limit":60,"audit_log":true}',
    '{"tools":[{"name":"shell","require_approval":true}]}',
    '{"description":"no shell access"}',
    json.dumps({"tools": ["read_project_files"], "scope": "read",
                "sandbox": True, "audit_log": True,
                "allowlist": ["docs.example.com"],
                "require_approval": True, "rate_limit": 60}),
    "tools: shell\nrequire_approval is mentioned",
    "this agent has no shell access",
    "{}",
]


def _normalised(report_dict):
    return {
        "risk_score": report_dict["risk_score"],
        "grade": report_dict["grade"],
        "mode": report_dict["mode"],
        "findings": [(f["rule_id"], f["points"], f["evidence"])
                     for f in report_dict["findings"]],
        "guardrails_present": report_dict["guardrails_present"],
        "guardrails_missing": report_dict["guardrails_missing"],
        "guardrail_details": report_dict["guardrail_details"],
        "guardrails_unconfirmed": report_dict["guardrails_unconfirmed"],
    }


@unittest.skipUnless(shutil.which("node"), "node not available")
class TestWebConsistency(unittest.TestCase):
    def test_index_html_logic_matches_python(self):
        here = os.path.dirname(os.path.abspath(__file__))
        with open(os.path.join(here, "index.html"), encoding="utf-8") as fh:
            html = fh.read()
        script = re.search(r"<script>(.*?)</script>", html, re.S).group(1)
        # Execute the page's real script in Node's vm with a minimal DOM
        # stub (getElementById -> null, so no rendering is attempted).
        harness = (
            "const vm=require('vm');let input='';"
            "process.stdin.on('data',d=>input+=d).on('end',()=>{"
            "const payload=JSON.parse(input);"
            "const ctx={document:{getElementById:()=>null},console};"
            "vm.createContext(ctx);vm.runInContext(payload.script,ctx);"
            "const out=payload.fixtures.map(f=>ctx.auditConfig(f));"
            "process.stdout.write(JSON.stringify(out));});"
        )
        proc = subprocess.run(
            ["node", "-e", harness],
            input=json.dumps({"script": script, "fixtures": WEB_FIXTURES}),
            capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        web_reports = json.loads(proc.stdout)
        self.assertEqual(len(web_reports), len(WEB_FIXTURES))
        for fixture, web in zip(WEB_FIXTURES, web_reports):
            self.assertEqual(_normalised(web),
                             _normalised(audit(fixture).to_dict()), fixture)
            # Web evidence is redacted too.
            self.assertNotIn("EXAMPLEONLY", json.dumps(web))


if __name__ == "__main__":
    unittest.main()
