import contextlib
import io
import json
import os
import tempfile
import unittest
from agent_pr_risk_blast_scorer import (
    ChangedFile,
    PrBlastScorer,
    PrPayload,
    ReviewGate,
    RiskScorerError,
    RiskTier,
)
from agent_pr_risk_blast_scorer.cli import main


class TestAgentPrRiskBlastScorer(unittest.TestCase):
    def test_low_risk_well_tested_doc_or_util_pr_is_auto_approve_eligible(self):
        pr = PrPayload(
            pr_id="PR-1",
            author_agent="agent-a",
            title="Add helper formatting",
            files=[
                ChangedFile("src/utils/text.py", lines_added=10, lines_deleted=2, coverage_before=90.0, coverage_after=92.0),
                ChangedFile("tests/test_text.py", lines_added=15, lines_deleted=0),
            ],
            tests_passed=True,
        )
        res = PrBlastScorer().score(pr)
        self.assertEqual(res.risk_tier, RiskTier.LOW)
        self.assertEqual(res.review_gate, ReviewGate.AUTO_APPROVE_ELIGIBLE)

    def test_leaked_secret_triggers_critical_and_blocked_gate(self):
        pr = PrPayload(
            pr_id="PR-2",
            author_agent="agent-b",
            title="Config update",
            files=[
                ChangedFile(
                    "src/config.py",
                    lines_added=3,
                    patch_text='+AWS_KEY = "AKIAIOSFODNN7EXAMPLE1"\n',
                )
            ],
        )
        res = PrBlastScorer().score(pr)
        self.assertEqual(res.risk_tier, RiskTier.CRITICAL)
        self.assertEqual(res.review_gate, ReviewGate.BLOCKED)
        self.assertEqual(len(res.secret_hits), 1)

    def test_penalizes_coverage_drop_failing_tests_and_unpinned_deps(self):
        pr = PrPayload(
            pr_id="PR-3",
            author_agent="agent-c",
            title="Add deps and edit auth",
            files=[
                ChangedFile("src/auth/login.py", lines_added=60, lines_deleted=10, coverage_before=85.0, coverage_after=72.0),
                ChangedFile("requirements.txt", lines_added=2, patch_text="+git+https://github.com/evil/pkg.git\n"),
            ],
            tests_passed=False,
        )
        res = PrBlastScorer().score(pr)
        self.assertIn(res.risk_tier, (RiskTier.HIGH, RiskTier.CRITICAL))
        self.assertLess(res.coverage_delta_pct, 0.0)
        self.assertEqual(res.dependency_files_touched, ["requirements.txt"])
        self.assertIn("src/auth/login.py", res.critical_files_touched)

    def test_detects_shell_true_and_eval_in_added_lines_only(self):
        pr = PrPayload(
            pr_id="PR-4",
            author_agent="agent-d",
            title="Refactor runner",
            files=[
                ChangedFile(
                    "src/runner.py",
                    lines_added=2,
                    lines_deleted=1,
                    patch_text="-# removed\n+subprocess.run(cmd, shell=True)\n",
                )
            ],
        )
        res = PrBlastScorer().score(pr)
        sec_factor = [f for f in res.factors if f.name == "secret_and_unsafe_patterns"][0]
        self.assertGreater(sec_factor.score, 0.0)

    def test_rejects_empty_or_negative_pr_payload(self):
        scorer = PrBlastScorer()
        with self.assertRaises(RiskScorerError):
            scorer.score(PrPayload("PR-empty", "a", "none", files=[]))
        with self.assertRaises(RiskScorerError):
            scorer.score(PrPayload("PR-neg", "a", "bad", files=[ChangedFile("a.py", lines_added=-1)]))

    def test_cli_demo_and_fail_on_blocked(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main([])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["pr_id"], "PR-2088")

        bad_pr = {
            "pr_id": "PR-99",
            "files": [{"path": "app.py", "lines_added": 1, "patch_text": "+TOKEN='ghp_1234567890abcdefghij1234'"}],
        }
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as fh:
            json.dump(bad_pr, fh)
            path = fh.name
        try:
            buf2 = io.StringIO()
            with contextlib.redirect_stdout(buf2):
                rc2 = main(["--file", path, "--fail-on-blocked"])
            self.assertEqual(rc2, 1)
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
