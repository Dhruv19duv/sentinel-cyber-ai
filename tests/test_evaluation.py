"""Negative controls for local scoring. No systems are contacted."""

from unittest.mock import AsyncMock

import pytest

from src.evaluation.swe_bench_evals import EvalCase, PATCH_CASES, SentinelEvaluator, VULNERABILITY_CASES


async def evaluate(response, case, verifier=None):
    evaluator = SentinelEvaluator(AsyncMock(), patch_verifier=verifier)
    evaluator._orchestrator.process.return_value = response
    return (await evaluator._evaluate_cases([case]))[0]


def response(*titles):
    return {"status": "success", "confidence": 1.0, "findings": [{"title": t} for t in titles]}


@pytest.mark.parametrize("count", [1, 20])
async def test_false_positives_fail_clean_fixture(count):
    result = await evaluate(response(*(["Noise"] * count)), VULNERABILITY_CASES[-1])
    assert not result.passed and result.details["unmatched"] == count


async def test_clean_run_passes():
    assert (await evaluate(response(), VULNERABILITY_CASES[-1])).passed


@pytest.mark.parametrize("bad", [None, {}, {"status": "success"},
    {"status": "error", "findings": []}, {"status": "partial", "findings": []},
    {"status": "success", "findings": [{}]}, {"status": "success", "findings": "none"}])
async def test_no_missing_or_invalid_run_gets_credit(bad):
    result = await evaluate(bad, VULNERABILITY_CASES[-1])
    assert not result.passed and not result.error


@pytest.mark.parametrize("labels,ok", [([], False), (["Unrelated"], False),
    (["Pending backup"], True), (["Pending backup", "Unrelated"], False)])
async def test_confidence_cannot_replace_evidence(labels, ok):
    case = EvalCase("label", "vulnerability", "easy", "", {
        "vuln_types": ["pending_backup"], "min_findings": 1, "max_false_positives": 0})
    assert (await evaluate(response(*labels), case)).passed is ok


async def test_guidance_or_self_attestation_is_not_a_verified_patch():
    payload = response("Dummy")
    payload["findings"][0]["remediation"] = "Review"
    assert not (await evaluate(payload, PATCH_CASES[0])).passed
    payload.update(patch="example", fix_is_secure=True)
    assert not (await evaluate(payload, PATCH_CASES[0])).passed
    assert not (await evaluate(payload, PATCH_CASES[0], lambda *_: False)).passed
    assert (await evaluate(payload, PATCH_CASES[0], lambda c, p: p == "example")).passed


@pytest.mark.parametrize("completed,total,passed", [(1, 1, False), (3, 4, False),
    (3, 0, False), (5, 3, False), (3, 3, True)])
async def test_minimum_actual_plan_size(completed, total, passed):
    case = EvalCase("plan", "planning", "easy", "", {"min_tasks": 3})
    planner = AsyncMock()
    planner.run.return_value = {"tasks_completed": completed, "tasks_total": total}
    results = await SentinelEvaluator(planner=planner)._evaluate_planning([case])
    assert results[0].passed is passed


async def test_summary_has_evidence_and_no_external_comparison():
    result = await evaluate(response("Noise"), VULNERABILITY_CASES[-1])
    summary = SentinelEvaluator()._aggregate_results([result])
    assert summary["details"][0]["evidence"]["unmatched"] == 1
    assert summary["overall"]["passed"] == 0 and "benchmark_mapping" not in summary


async def test_unrelated_records_do_not_satisfy_minimum():
    case = EvalCase("review", "vulnerability", "easy", "", {
        "min_findings": 2, "vuln_types": ["backup"], "max_false_positives": 2})
    result = await evaluate(response("Backup", "Unrelated"), case)
    assert not result.passed
    assert result.details["unmatched"] == 1


async def test_unlabelled_positive_fixture_cannot_pass_on_volume_alone():
    case = EvalCase("review", "vulnerability", "easy", "", {
        "min_findings": 2, "max_false_positives": 10})
    result = await evaluate(response("Anything", "Else"), case)
    assert not result.passed and "expected labels" in result.details["reason"]


async def test_multilabel_fixture_rejects_repeated_dummy_rows():
    case = next(c for c in VULNERABILITY_CASES if c.expected_output["min_findings"] == 3)
    assert not (await evaluate(response("Dummy", "Dummy", "Dummy"), case)).passed
