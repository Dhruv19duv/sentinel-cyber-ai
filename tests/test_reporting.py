import json
from pathlib import Path
from unittest.mock import patch

import pytest

from src import reporting
from src.agents.report_agent import ReportGeneratorAgent

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "src" / "api" / "findings.json"


def test_sample_contract():
    source = json.loads(SAMPLE.read_text(encoding="utf-8"))
    report = reporting.summarize(source)
    assert report["received"] == 5
    assert report["duplicates"] == 1
    assert report["counts"]["HIGH"] == 2
    assert len(report["findings"]) == 4
    first = report["findings"][0]
    assert first["owner"] == "Platform" and first["remediation"]
    assert first["severity"] == "HIGH" and "105" in first["description"]
    assert "owner" not in source["findings"][1]
    rendered = reporting.markdown(report)
    assert rendered == (ROOT / "examples" / "review.md").read_text(encoding="utf-8")
    assert ReportGeneratorAgent().generate_report(source, "triage") == rendered


@pytest.mark.parametrize("field", ["line", "column", "block", "rule_id", "service", "file", "asset", "cwe"])
def test_distinct_locations_and_rules_survive(field):
    row = {"title": "Notice", "file": "one", "line": 1}
    other = dict(row, **{field: 2 if field in ("line", "column", "block") else "two"})
    assert reporting.summarize([row, other])["duplicates"] == 0


def test_unknown_locations_are_not_evidence_of_identity():
    report = reporting.summarize([{"title": "Notice", "location": "Unknown"}] * 2)
    assert len(report["findings"]) == 2
    assert report["counts"]["UNKNOWN"] == 2


def test_partial_empty_is_not_a_clean_bill_of_health():
    text = reporting.markdown(reporting.summarize({"status": "partial", "findings": []}))
    assert "Incomplete" in text and "Coverage is unknown" in text


def test_omit_unrecognized_fields_and_escape_markup():
    doc = reporting.summarize([{"title": "a\n## text ` [link](url)", "token": "PRIVATE"}])
    text = reporting.markdown(doc)
    assert "PRIVATE" not in text and "PRIVATE" not in json.dumps(doc)
    assert "\n## text" not in text and "`` a ## text" in text


@pytest.mark.parametrize("value", [None, {}, {"status": "error", "findings": []}, 1, [{}],
                                  [None], [{"title": " " }], [{"title": "a", "line": True}],
                                  [{"title": "a", "severity": 7}], [{"title": "a", "owner": "x"*4097}]])
def test_reject_malformed(value):
    with pytest.raises(ValueError):
        reporting.summarize(value)


def test_limits(tmp_path):
    with pytest.raises(ValueError):
        reporting.summarize([{"title": "a"}] * 5001)
    f = tmp_path / "large.json"
    f.write_bytes(b" " * (reporting.MAX_BYTES + 1))
    with pytest.raises(SystemExit) as exc:
        reporting.main([str(f)])
    assert exc.value.code == 2


def test_no_model_call_by_default(capsys):
    with patch("src.reporting.http.client.HTTPConnection") as connection:
        reporting.main([str(SAMPLE), "--format", "json"])
    connection.assert_not_called()
    assert "draft" not in json.loads(capsys.readouterr().out)


def test_model_only_receives_counts_and_cannot_change_records(capsys):
    with patch("src.reporting.http.client.HTTPConnection") as connection:
        conn = connection.return_value
        reply = conn.getresponse.return_value
        reply.status = 200
        reply.read.return_value = b'{"done":true,"response":"Draft for review."}'
        reporting.main([str(SAMPLE), "--format", "json", "--ollama-model", "sample"])
    connection.assert_called_once_with("127.0.0.1", 11434, timeout=20)
    request = json.loads(conn.request.call_args.args[2])
    assert request["stream"] is False and '"HIGH": 2' in request["prompt"]
    for private in ["Orders", "Payments", "Audit logs", "Platform", "policy/logs.yml"]:
        assert private not in request["prompt"]
    report = json.loads(capsys.readouterr().out)
    assert report.pop("draft")["text"] == "Draft for review."
    assert report == reporting.summarize(json.loads(SAMPLE.read_text()))
    conn.close.assert_called_once()


@pytest.mark.parametrize("failure", [TimeoutError(), ValueError(), ConnectionRefusedError()])
def test_draft_error_leaves_results_intact(failure, capsys):
    with patch("src.reporting.draft_summary", side_effect=failure):
        reporting.main([str(SAMPLE), "--ollama-model", "sample"])
    out = capsys.readouterr()
    assert out.out == (ROOT / "examples" / "review.md").read_text(encoding="utf-8")
    assert "unavailable" in out.err
