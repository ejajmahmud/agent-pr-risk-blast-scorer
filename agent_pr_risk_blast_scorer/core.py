"""Core blast-radius, coverage delta, dependency churn, and secret scanner for agent PRs."""
import fnmatch
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Sequence, Tuple


class RiskScorerError(ValueError):
    """Raised when a PR payload contains invalid metrics."""


class RiskTier(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ReviewGate(str, Enum):
    AUTO_APPROVE_ELIGIBLE = "auto_approve_eligible"
    STANDARD_REVIEW = "standard_review"
    SENIOR_SECURITY_REVIEW = "senior_security_review"
    BLOCKED = "blocked"


_DEFAULT_CRITICAL_PATTERNS: Tuple[Tuple[str, float, str], ...] = (
    ("*auth*", 12.0, "authentication/authorization path"),
    ("*security*", 12.0, "security control path"),
    ("*billing*", 11.0, "billing/payment path"),
    ("*payment*", 11.0, "billing/payment path"),
    ("*migration*", 10.0, "database schema migration"),
    ("*.github/workflows/*", 10.0, "CI/CD workflow definition"),
    ("*dockerfile*", 8.0, "container build definition"),
    ("*terraform*", 10.0, "infrastructure-as-code"),
    ("*iam*", 12.0, "IAM permissions configuration"),
)

_DEPENDENCY_MANIFEST_NAMES: Tuple[str, ...] = (
    "requirements.txt",
    "requirements-dev.txt",
    "pyproject.toml",
    "package.json",
    "package-lock.json",
    "cargo.toml",
    "go.mod",
    "pipfile",
)

_SECRET_PATTERNS: Tuple[Tuple[re.Pattern, str], ...] = (
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AWS Access Key ID"),
    (re.compile(r"ghp_[A-Za-z0-9]{20,}"), "GitHub Personal Access Token"),
    (re.compile(r"sk-[A-Za-z0-9_-]{20,}"), "API Secret Key"),
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "Private Key Material"),
    (re.compile(r"(?i)(?:api_key|secret_key|password|token)\s*=\s*['\"][A-Za-z0-9_/+=-]{12,}['\"]"), "Hardcoded Credential Literal"),
)

_DANGEROUS_CODE_PATTERNS: Tuple[Tuple[re.Pattern, str], ...] = (
    (re.compile(r"\bsubprocess\.[A-Za-z_]+\([^)]*shell\s*=\s*True"), "subprocess with shell=True"),
    (re.compile(r"\beval\s*\("), "dynamic eval() call"),
    (re.compile(r"\bchmod\s+777\b"), "world-writable chmod 777"),
    (re.compile(r"curl\s+[^|\n]+\|\s*(?:ba)?sh"), "curl-pipe-shell execution"),
)

_UNPINNED_DEP_RE = re.compile(
    r"(?:git\+https?://|\"\*\"|:\s*\"latest\"|==\s*\*|>=?\s*0\b)", re.IGNORECASE
)


@dataclass
class ChangedFile:
    """File-level diff stats and optional coverage readings in a PR."""

    path: str
    lines_added: int = 0
    lines_deleted: int = 0
    patch_text: str = ""
    is_new: bool = False
    is_deleted: bool = False
    coverage_before: Optional[float] = None
    coverage_after: Optional[float] = None


@dataclass
class PrPayload:
    """Pull request metadata and changed files authored by a coding agent."""

    pr_id: str
    author_agent: str
    title: str
    files: List[ChangedFile] = field(default_factory=list)
    base_branch: str = "main"
    tests_passed: bool = True


@dataclass
class ScorerPolicy:
    """Thresholds controlling risk tier classification and governance gates."""

    low_max: float = 24.0
    medium_max: float = 49.0
    high_max: float = 74.0
    min_test_ratio: float = 0.25
    block_on_secrets: bool = True


@dataclass
class RiskFactor:
    """Single scored dimension contributing to the overall PR blast score."""

    name: str
    score: float
    max_score: float
    detail: str
    evidence: List[str] = field(default_factory=list)


@dataclass
class RiskAssessment:
    """Complete governance risk score, gate decision, and remediation tips."""

    pr_id: str
    author_agent: str
    total_score: float
    risk_tier: RiskTier
    review_gate: ReviewGate
    blast_radius_score: float
    secret_hits: List[str]
    critical_files_touched: List[str]
    dependency_files_touched: List[str]
    coverage_delta_pct: Optional[float]
    factors: List[RiskFactor]
    recommendations: List[str]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "pr_id": self.pr_id,
            "author_agent": self.author_agent,
            "total_score": round(self.total_score, 2),
            "risk_tier": self.risk_tier.value,
            "review_gate": self.review_gate.value,
            "blast_radius_score": round(self.blast_radius_score, 2),
            "secret_hits": self.secret_hits,
            "critical_files_touched": self.critical_files_touched,
            "dependency_files_touched": self.dependency_files_touched,
            "coverage_delta_pct": (
                round(self.coverage_delta_pct, 2)
                if self.coverage_delta_pct is not None
                else None
            ),
            "factors": [
                {
                    "name": f.name,
                    "score": round(f.score, 2),
                    "max_score": f.max_score,
                    "detail": f.detail,
                    "evidence": f.evidence,
                }
                for f in self.factors
            ],
            "recommendations": self.recommendations,
        }


def _is_test_file(path: str) -> bool:
    low = path.replace("\\", "/").lower()
    base = low.rsplit("/", 1)[-1]
    return (
        "/tests/" in low
        or low.startswith("tests/")
        or "/test/" in low
        or base.startswith("test_")
        or base.endswith("_test.py")
        or ".test." in base
        or ".spec." in base
    )


def _added_lines(patch_text: str) -> List[str]:
    if not patch_text:
        return []
    lines: List[str] = []
    for raw in patch_text.splitlines():
        if raw.startswith("+++"):
            continue
        if raw.startswith("+"):
            lines.append(raw[1:])
        elif not raw.startswith("-") and not raw.startswith("@@"):
            lines.append(raw)
    return lines


class PrBlastScorer:
    """Computes quantitative blast-radius and governance scores for agent PRs."""

    def __init__(self, policy: Optional[ScorerPolicy] = None) -> None:
        self.policy = policy or ScorerPolicy()

    def score(self, pr: PrPayload) -> RiskAssessment:
        if not pr.files:
            raise RiskScorerError(f"PR '{pr.pr_id}' contains no changed files")
        for cf in pr.files:
            if cf.lines_added < 0 or cf.lines_deleted < 0:
                raise RiskScorerError(f"Negative diff line count for '{cf.path}'")

        recommendations: List[str] = []

        # 1. Critical-path & blast radius factor (0..30).
        crit_files: List[str] = []
        crit_pts = 0.0
        crit_ev: List[str] = []
        total_churn = sum(cf.lines_added + cf.lines_deleted for cf in pr.files)

        for cf in pr.files:
            norm = cf.path.replace("\\", "/").lower()
            for pat, weight, desc in _DEFAULT_CRITICAL_PATTERNS:
                if fnmatch.fnmatch(norm, pat):
                    crit_files.append(cf.path)
                    crit_pts += weight
                    crit_ev.append(f"{cf.path} ({desc})")
                    break

        spread_pts = min(10.0, len(pr.files) * 1.1 + total_churn / 150.0)
        blast_score = min(30.0, crit_pts + spread_pts)
        factor_blast = RiskFactor(
            name="critical_path_blast_radius",
            score=blast_score,
            max_score=30.0,
            detail=f"{len(crit_files)} critical file(s), {len(pr.files)} total file(s), {total_churn} churn lines",
            evidence=crit_ev,
        )
        if crit_files:
            recommendations.append(f"Require domain owner review for critical paths: {', '.join(crit_files[:3])}")

        # 2. Coverage delta & test-ratio factor (0..25).
        cov_deltas = [
            cf.coverage_after - cf.coverage_before
            for cf in pr.files
            if cf.coverage_before is not None and cf.coverage_after is not None
        ]
        avg_cov_delta: Optional[float] = (
            sum(cov_deltas) / len(cov_deltas) if cov_deltas else None
        )
        test_churn = sum(cf.lines_added + cf.lines_deleted for cf in pr.files if _is_test_file(cf.path))
        prod_churn = sum(cf.lines_added + cf.lines_deleted for cf in pr.files if not _is_test_file(cf.path))

        cov_score = 0.0
        cov_ev: List[str] = []
        if not pr.tests_passed:
            cov_score += 20.0
            cov_ev.append("Test suite reported failing status")
            recommendations.append("Fix failing test suite before review")
        if avg_cov_delta is not None and avg_cov_delta < 0:
            drop = abs(avg_cov_delta)
            cov_score += min(15.0, drop * 1.5)
            cov_ev.append(f"Coverage dropped by {drop:.1f}%")
            recommendations.append("Add tests to recover negative coverage delta")
        if prod_churn > 20:
            ratio = test_churn / float(prod_churn)
            if ratio < self.policy.min_test_ratio:
                deficit = (self.policy.min_test_ratio - ratio) / self.policy.min_test_ratio
                cov_score += min(10.0, deficit * 10.0)
                cov_ev.append(f"Low test-to-prod churn ratio ({ratio:.2f} < {self.policy.min_test_ratio:.2f})")
                recommendations.append("Increase unit test coverage proportional to production diff")
        cov_score = min(25.0, cov_score)
        factor_cov = RiskFactor(
            name="coverage_and_test_gate",
            score=cov_score,
            max_score=25.0,
            detail=f"tests_passed={pr.tests_passed}, prod_churn={prod_churn}, test_churn={test_churn}",
            evidence=cov_ev,
        )

        # 3. Dependency & supply-chain churn factor (0..20).
        dep_files: List[str] = []
        dep_score = 0.0
        dep_ev: List[str] = []
        for cf in pr.files:
            base = cf.path.replace("\\", "/").lower().rsplit("/", 1)[-1]
            if base in _DEPENDENCY_MANIFEST_NAMES or base == "dockerfile":
                dep_files.append(cf.path)
                dep_score += 7.0
                dep_ev.append(f"Modified manifest {cf.path}")
                for line in _added_lines(cf.patch_text):
                    if _UNPINNED_DEP_RE.search(line):
                        dep_score += 6.0
                        dep_ev.append(f"Unpinned/git dependency in {cf.path}: {line.strip()[:60]}")
        dep_score = min(20.0, dep_score)
        factor_dep = RiskFactor(
            name="dependency_supply_chain",
            score=dep_score,
            max_score=20.0,
            detail=f"{len(dep_files)} manifest file(s) modified",
            evidence=dep_ev,
        )
        if dep_files:
            recommendations.append("Audit dependency pins and lockfile hashes")

        # 4. Secret & dangerous code pattern factor (0..25).
        secret_hits: List[str] = []
        sec_score = 0.0
        sec_ev: List[str] = []
        for cf in pr.files:
            for line in _added_lines(cf.patch_text):
                for pat, label in _SECRET_PATTERNS:
                    if pat.search(line):
                        hit = f"{label} in {cf.path}"
                        secret_hits.append(hit)
                        sec_score += 25.0
                        sec_ev.append(hit)
                for pat, label in _DANGEROUS_CODE_PATTERNS:
                    if pat.search(line):
                        sec_score += 8.0
                        sec_ev.append(f"{label} in {cf.path}")
        sec_score = min(25.0, sec_score)
        factor_sec = RiskFactor(
            name="secret_and_unsafe_patterns",
            score=sec_score,
            max_score=25.0,
            detail=f"{len(secret_hits)} secret hit(s), {len(sec_ev)} security indicator(s)",
            evidence=sec_ev,
        )
        if secret_hits:
            recommendations.append("Revoke exposed secrets and scrub credentials from diff")

        total_score = min(100.0, blast_score + cov_score + dep_score + sec_score)
        if secret_hits and self.policy.block_on_secrets:
            total_score = max(total_score, 85.0)
            tier = RiskTier.CRITICAL
            gate = ReviewGate.BLOCKED
        elif total_score > self.policy.high_max:
            tier = RiskTier.CRITICAL
            gate = ReviewGate.BLOCKED if not pr.tests_passed else ReviewGate.SENIOR_SECURITY_REVIEW
        elif total_score > self.policy.medium_max:
            tier = RiskTier.HIGH
            gate = ReviewGate.SENIOR_SECURITY_REVIEW
        elif total_score > self.policy.low_max:
            tier = RiskTier.MEDIUM
            gate = ReviewGate.STANDARD_REVIEW
        else:
            tier = RiskTier.LOW
            gate = (
                ReviewGate.AUTO_APPROVE_ELIGIBLE
                if pr.tests_passed and not crit_files
                else ReviewGate.STANDARD_REVIEW
            )

        return RiskAssessment(
            pr_id=pr.pr_id,
            author_agent=pr.author_agent,
            total_score=total_score,
            risk_tier=tier,
            review_gate=gate,
            blast_radius_score=blast_score,
            secret_hits=secret_hits,
            critical_files_touched=sorted(set(crit_files)),
            dependency_files_touched=dep_files,
            coverage_delta_pct=avg_cov_delta,
            factors=[factor_blast, factor_cov, factor_dep, factor_sec],
            recommendations=recommendations,
        )
