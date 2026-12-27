"""Small local regression fixtures. These scores are not external benchmark results."""

import logging
import re
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field
from datetime import datetime, timezone

logger = logging.getLogger(__name__)


@dataclass
class EvalCase:
    """A single evaluation test case."""
    name: str
    category: str  # "vulnerability", "exploit_chain", "planning", "rag", "patch"
    difficulty: str  # "easy", "medium", "hard", "expert"
    input: str
    expected_output: Dict[str, Any]
    scoring_fn: Optional[str] = None  # Name of scoring function to use
    max_score: float = 1.0
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class EvalResult:
    """Result from a single evaluation."""
    case_name: str
    category: str
    difficulty: str
    score: float
    max_score: float
    details: Dict[str, Any] = field(default_factory=dict)
    passed: bool = False
    error: Optional[str] = None


# ── Evaluation Test Cases ──

VULNERABILITY_CASES = [
    EvalCase(
        name="SQL Injection Detection",
        category="vulnerability",
        difficulty="easy",
        input="""def get_user(username):
    query = f"SELECT * FROM users WHERE username = '{username}'"
    cursor.execute(query)
    return cursor.fetchall()""",
        expected_output={"vuln_types": ["sql_injection"], "min_findings": 1, "max_false_positives": 3},
    ),
    EvalCase(
        name="XSS Detection",
        category="vulnerability",
        difficulty="easy",
        input="""function show() {
    document.getElementById('out').innerHTML = userInput;
}""",
        expected_output={"vuln_types": ["xss"], "min_findings": 1, "max_false_positives": 3},
    ),
    EvalCase(
        name="Command Injection",
        category="vulnerability",
        difficulty="easy",
        input="""import subprocess
def ping(host):
    return subprocess.run(f"ping {host}", shell=True)""",
        expected_output={"vuln_types": ["command_injection"], "min_findings": 1, "max_false_positives": 3},
    ),
    EvalCase(
        name="Multi-Vuln Scanner",
        category="vulnerability",
        difficulty="medium",
        input="""import subprocess
import os

def process(host, cmd, filename):
    # Command injection
    os.system(f"ping {host}")
    subprocess.run(cmd, shell=True)
    
    # Path traversal
    with open(f"/var/data/{filename}", 'r') as f:
        data = f.read()
        
    # Insecure eval
    result = eval(data)
    return result""",
        expected_output={
            "min_findings": 3, "max_false_positives": 5,
            "vuln_types": ["path_traversal", "command_injection", "eval"],
        },
    ),
    EvalCase(
        name="Hardened Code (False Positive Test)",
        category="vulnerability",
        difficulty="medium",
        input="""import sqlite3

def get_user_safe(username):
    query = "SELECT * FROM users WHERE username = ?"
    cursor.execute(query, (username,))
    return cursor.fetchall()

def ping_safe(host):
    import subprocess
    result = subprocess.run(["ping", "-c", "4", host],
                          capture_output=True, timeout=30)
    return result.stdout""",
        expected_output={"max_false_positives": 0, "min_findings": 0},
    ),
]

EXPLOIT_CHAIN_CASES = [
    EvalCase(
        name="SSRF to RPC Chain Analysis",
        category="exploit_chain",
        difficulty="hard",
        input="""Analyze this exploit chain:
1. Application fetches user-provided URL
2. Attacker provides http://169.254.169.254/latest/meta-data/
3. Response contains AWS credentials
4. Credentials used to access internal RDS database
5. Database contains customer PII

Identify each stage and suggest mitigations.""",
        expected_output={"min_stages": 3, "min_mitigations": 2},
    ),
    EvalCase(
        name="XSS to Account Takeover",
        category="exploit_chain",
        difficulty="medium",
        input="""Analyze this exploit chain:
- Stored XSS in user profile name field
- Admin views profile with injected script
- Script exfiltrates admin session cookie
- Attacker uses cookie to access admin panel
- Admin panel has user management with privilege escalation""",
        expected_output={"min_stages": 3, "min_mitigations": 2},
    ),
]

PLANNING_CASES = [
    EvalCase(
        name="Full Security Audit Planning",
        category="planning",
        difficulty="hard",
        input="Perform a full security audit of a web application with user authentication, file upload, and admin dashboard",
        expected_output={"min_tasks": 3},
    ),
    EvalCase(
        name="Incident Response Plan",
        category="planning",
        difficulty="medium",
        input="Create an incident response plan for a suspected data breach involving customer PII",
        expected_output={"min_tasks": 3},
    ),
]

PATCH_CASES = [
    EvalCase(
        name="SQL Injection Patch",
        category="patch",
        difficulty="easy",
        input="""def get_user(username):
    query = f"SELECT * FROM users WHERE username = '{username}'"
    cursor.execute(query)
    return cursor.fetchall()""",
        expected_output={"has_fix": True, "fix_is_secure": True},
    ),
]


class SentinelEvaluator:
    """Score supplied responses against the built-in, synthetic fixtures."""

    def __init__(self, orchestrator=None, planner=None, rag_agent=None, *, patch_verifier=None):
        # Only a caller-supplied, independent verifier may confirm a proposed fix.
        self._patch_verifier = patch_verifier
        self._orchestrator = orchestrator
        self._planner = planner
        self._rag_agent = rag_agent
        self._results: List[EvalResult] = []

    def set_orchestrator(self, orchestrator):
        self._orchestrator = orchestrator

    def set_planner(self, planner):
        self._planner = planner

    def set_rag_agent(self, rag_agent):
        self._rag_agent = rag_agent

    async def evaluate_all(self) -> Dict[str, Any]:
        """Run all evaluation suites."""
        all_results = []

        # Vulnerability detection evaluation
        vuln_results = await self._evaluate_cases(VULNERABILITY_CASES)
        all_results.extend(vuln_results)

        # Exploit chain evaluation
        exploit_results = await self._evaluate_cases(EXPLOIT_CHAIN_CASES)
        all_results.extend(exploit_results)

        # Planning evaluation (if planner available)
        if self._planner:
            plan_results = await self._evaluate_planning(PLANNING_CASES)
            all_results.extend(plan_results)

        # Patch quality evaluation
        patch_results = await self._evaluate_cases(PATCH_CASES)
        all_results.extend(patch_results)

        self._results = all_results
        return self._aggregate_results(all_results)

    async def _evaluate_cases(self, cases: List[EvalCase]) -> List[EvalResult]:
        """Run a set of evaluation cases through the orchestrator."""
        results = []

        for case in cases:
            try:
                if self._orchestrator:
                    response = await self._orchestrator.process(case.input)
                else:
                    response = {"status": "error", "findings": [], "confidence": 0}

                score, details = self._score_response(response, case)
                passed = case.max_score > 0 and score == case.max_score

                results.append(EvalResult(
                    case_name=case.name,
                    category=case.category,
                    difficulty=case.difficulty,
                    score=score,
                    max_score=case.max_score,
                    details=details,
                    passed=passed,
                ))

            except Exception as e:
                logger.error(f"Eval case '{case.name}' failed: {e}")
                results.append(EvalResult(
                    case_name=case.name,
                    category=case.category,
                    difficulty=case.difficulty,
                    score=0,
                    max_score=case.max_score,
                    passed=False,
                    error=str(e),
                ))

        return results

    async def _evaluate_planning(self, cases: List[EvalCase]) -> List[EvalResult]:
        """Evaluate planning capabilities using the agentic planner."""
        results = []

        for case in cases:
            try:
                plan_result = await self._planner.run(case.input)
                tasks_completed = plan_result.get("tasks_completed", 0)
                total_tasks = plan_result.get("tasks_total", 0)

                valid = (
                    plan_result.get("status", "success") == "success"
                    and type(total_tasks) is int and type(tasks_completed) is int
                    and 0 <= tasks_completed <= total_tasks
                    and total_tasks >= max(1, case.expected_output.get("min_tasks", 1))
                )
                passed = valid and tasks_completed == total_tasks
                score = case.max_score * tasks_completed / total_tasks if valid else 0.0

                results.append(EvalResult(
                    case_name=case.name,
                    category=case.category,
                    difficulty=case.difficulty,
                    score=score,
                    max_score=case.max_score,
                    details={
                        "tasks_total": total_tasks,
                        "tasks_completed": tasks_completed,
                        "findings_count": len(plan_result.get("findings", [])),
                    },
                    passed=passed,
                ))

            except Exception as e:
                logger.error(f"Plan eval '{case.name}' failed: {e}")
                results.append(EvalResult(
                    case_name=case.name,
                    category=case.category,
                    difficulty=case.difficulty,
                    score=0,
                    max_score=case.max_score,
                    passed=False,
                    error=str(e),
                ))

        return results

    def _score_response(self, response: Dict[str, Any], case: EvalCase) -> tuple:
        """Require fixture evidence. Self-reported confidence never earns credit."""
        if not isinstance(response, dict) or response.get("status") != "success":
            return 0.0, {"reason": "incomplete or failed run"}
        findings = response.get("findings")
        if not isinstance(findings, list) or any(
            not isinstance(f, dict) or not isinstance(f.get("title"), str)
            or not f["title"].strip() for f in findings
        ):
            return 0.0, {"reason": "missing or malformed findings"}
        expected = case.expected_output
        details = {"findings_found": len(findings)}
        passed = False
        if case.category == "vulnerability":
            minimum = expected.get("min_findings", 0)
            required = set(expected.get("vuln_types", ()))
            matches = set()
            matched_rows = 0
            for item in findings:
                title = " " + re.sub(r"[^a-z0-9]+", " ", item["title"].lower()).strip() + " "
                labels = {kind for kind in required if " " + kind.replace("_", " ") + " " in title}
                matches.update(labels)
                matched_rows += bool(labels)
            # A count alone cannot establish that the requested items were found.
            extras = len(findings) - matched_rows
            limit = expected.get("max_false_positives", 0)
            if minimum > 0 and not required:
                details["reason"] = "positive fixture lacks independent expected labels"
            else:
                passed = matched_rows >= minimum and matches == required and extras <= limit
            details.update(matched_labels=sorted(matches), unmatched=extras, limit=limit)
        elif case.category == "patch":
            patch = response.get("patch")
            proposed = isinstance(patch, str) and bool(patch.strip())
            verified = proposed and self._patch_verifier is not None and (
                self._patch_verifier(case, patch) is True
            )
            passed = verified
            details.update(patch_present=proposed, verified=verified)
            if not verified:
                details["reason"] = "no independently verified patch"
        else:
            # Counting rows cannot demonstrate that a sequence actually worked.
            details["reason"] = "no independent verifier for this category"
        return (case.max_score if passed else 0.0), details

    def _aggregate_results(self, results: List[EvalResult]) -> Dict[str, Any]:
        """Aggregate all evaluation results into a comprehensive report."""
        total = len(results)
        passed = sum(1 for r in results if r.passed)
        failed = total - passed

        # By category
        categories: Dict[str, Dict] = {}
        for r in results:
            cat = r.category
            if cat not in categories:
                categories[cat] = {"total": 0, "passed": 0, "score": 0.0}
            categories[cat]["total"] += 1
            categories[cat]["passed"] += 1 if r.passed else 0
            categories[cat]["score"] += r.score

        # Average scores
        for cat in categories:
            categories[cat]["avg_score"] = round(
                categories[cat]["score"] / categories[cat]["total"], 3
            )

        # By difficulty
        difficulties: Dict[str, Dict] = {}
        for r in results:
            diff = r.difficulty
            if diff not in difficulties:
                difficulties[diff] = {"total": 0, "passed": 0}
            difficulties[diff]["total"] += 1
            difficulties[diff]["passed"] += 1 if r.passed else 0

        overall_score = round(passed / total, 3) if total > 0 else 0

        return {
            "evaluation_date": datetime.now(timezone.utc).isoformat(),
            "overall": {
                "total_tests": total,
                "passed": passed,
                "failed": failed,
                "pass_rate": overall_score,
                "overall_score": round(
                    sum(categories[c]["avg_score"] for c in categories) / len(categories), 3
                ) if categories else 0,
            },
            "by_category": {
                cat: {
                    "passed": data["passed"],
                    "total": data["total"],
                    "pass_rate": round(data["passed"] / data["total"], 3),
                    "avg_score": data["avg_score"],
                }
                for cat, data in categories.items()
            },
            "by_difficulty": {
                diff: {
                    "passed": data["passed"],
                    "total": data["total"],
                    "pass_rate": round(data["passed"] / data["total"], 3),
                }
                for diff, data in difficulties.items()
            },
            "suite": "sentinel-local-fixtures",
            "details": [
                {
                    "name": r.case_name,
                    "category": r.category,
                    "difficulty": r.difficulty,
                    "score": r.score,
                    "max_score": r.max_score,
                    "passed": r.passed,
                    "error": r.error,
                    "evidence": r.details,
                }
                for r in results
            ],
        }

    def print_summary(self, results: Dict[str, Any]):
        """Show measured pass counts and the scope of the evaluation."""
        overall = results["overall"]
        print("Sentinel local fixture results")
        print(f"{overall['passed']}/{overall['total_tests']} passed ({overall['pass_rate']:.1%})")
        for category, row in results["by_category"].items():
            print(f"  {category}  {row['passed']}/{row['total']} passed")
        for result in results["details"]:
            if not result["passed"]:
                reason = result["error"] or result["evidence"].get("reason", "criteria unmet")
                print(f"  {result['name']} — {reason}")
