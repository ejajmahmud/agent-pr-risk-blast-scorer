"""CLI for Agent PR Risk Blast Scorer."""
import argparse
import json
from typing import Any, Dict, List, Optional
from .core import ChangedFile, PrBlastScorer, PrPayload, ReviewGate

_DEMO_PR: Dict[str, Any] = {
    "pr_id": "PR-2088",
    "author_agent": "coding-agent-pro",
    "title": "Refactor billing webhook signature check",
    "tests_passed": True,
    "files": [
        {
            "path": "src/billing/webhook.py",
            "lines_added": 28,
            "lines_deleted": 10,
            "coverage_before": 84.0,
            "coverage_after": 87.5,
            "patch_text": "+def verify_sig(payload, secret):\n+    return bool(payload and secret)\n",
        },
        {
            "path": "tests/test_webhook.py",
            "lines_added": 32,
            "lines_deleted": 0,
        },
    ],
}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Score agent-authored PRs for blast radius and security risk")
    parser.add_argument("--file", help="Path to JSON file describing a PrPayload")
    parser.add_argument("--fail-on-blocked", action="store_true", help="Exit 1 if review gate is BLOCKED")
    args = parser.parse_args(argv)

    if args.file:
        with open(args.file, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
    else:
        raw = _DEMO_PR

    files = [
        ChangedFile(
            path=str(f["path"]),
            lines_added=int(f.get("lines_added", 0)),
            lines_deleted=int(f.get("lines_deleted", 0)),
            patch_text=str(f.get("patch_text", "")),
            is_new=bool(f.get("is_new", False)),
            is_deleted=bool(f.get("is_deleted", False)),
            coverage_before=f.get("coverage_before"),
            coverage_after=f.get("coverage_after"),
        )
        for f in raw.get("files", [])
    ]
    pr = PrPayload(
        pr_id=str(raw["pr_id"]),
        author_agent=str(raw.get("author_agent", "unknown-agent")),
        title=str(raw.get("title", "")),
        files=files,
        base_branch=str(raw.get("base_branch", "main")),
        tests_passed=bool(raw.get("tests_passed", True)),
    )
    assessment = PrBlastScorer().score(pr)
    print(json.dumps(assessment.to_dict(), indent=2))
    if args.fail_on_blocked and assessment.review_gate == ReviewGate.BLOCKED:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
