"""Offline triage of existing findings. Also runs as a standalone skill script."""

import argparse
import http.client
import json
import re
import sys
import unicodedata
from collections import Counter
from pathlib import Path

LEVELS = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN")
MAX_BYTES = 2 * 1024 * 1024
MAX_RECORDS = 5000
TEXT_FIELDS = ("title", "rule_id", "cwe", "file", "path", "location", "description",
               "remediation", "severity", "owner", "service", "asset")


def _text(value):
    if value is None:
        return ""
    return " ".join(str(value).split())


def _severity(item):
    value = _text(item.get("severity")).upper()
    return value if value in LEVELS else "UNKNOWN"


def _key(item):
    # Preserve case in paths, identifiers and assets. A title alone is not an identity.
    title = _text(item.get("title")).casefold()
    path = item.get("file") or item.get("path")
    location = str(item.get("location") or "").strip()
    if location.casefold() in {"unknown", "n/a", "none"}:
        location = ""
    parts = (item.get("asset"), item.get("service"), path, item.get("line"),
             item.get("column"), location, item.get("block"))
    position = tuple(str(v).strip() if v is not None else "" for v in parts)
    rule = (_text(item.get("rule_id")), _text(item.get("cwe")))
    if not title or not any(position):
        return None
    return title, rule, position


def merge_findings(records):
    """Combine observations of the same issue at the same position in stable order."""
    output = []
    seen = {}
    for record in records:
        entry = dict(record, severity=_severity(record))
        key = _key(record)
        if key is None or key not in seen:
            if key is not None:
                seen[key] = len(output)
            output.append(entry)
            continue
        index = seen[key]
        previous = output[index]
        if LEVELS.index(entry["severity"]) < LEVELS.index(previous["severity"]):
            output[index], entry = entry, previous
        for field in ("description", "remediation", "owner"):
            if not _text(output[index].get(field)) and _text(entry.get(field)):
                output[index][field] = entry[field]
    return output


def summarize(payload):
    """Validate a JSON export and return only fields intended for human review."""
    if isinstance(payload, dict):
        if payload.get("status", "success") not in ("success", "partial"):
            raise ValueError("The source run did not succeed")
        records = payload.get("findings")
    else:
        records = payload
    if not isinstance(records, list) or len(records) > MAX_RECORDS:
        raise ValueError(f"Expected an array of at most {MAX_RECORDS} findings")
    cleaned = []
    for index, record in enumerate(records, 1):
        if not isinstance(record, dict):
            raise ValueError(f"Record {index} must be an object")
        row = {}
        for field in TEXT_FIELDS:
            value = record.get(field)
            if value is None:
                continue
            if not isinstance(value, str) or len(value) > 4096:
                raise ValueError(f"Record {index} has invalid {field}")
            if _text(value):
                row[field] = value.strip()
        if not row.get("title"):
            raise ValueError(f"Record {index} needs a title")
        for field in ("line", "column", "block"):
            value = record.get(field)
            if value is not None:
                if type(value) is not int or value < 1:
                    raise ValueError(f"Record {index} needs a positive integer for {field}")
                row[field] = value
        cleaned.append(row)
    rows = merge_findings(cleaned)
    rows.sort(key=lambda r: LEVELS.index(r["severity"]))
    counts = Counter(r["severity"] for r in rows)
    return {
        "status": payload.get("status", "success") if isinstance(payload, dict) else "success",
        "received": len(records),
        "duplicates": len(records) - len(rows),
        "counts": {level: counts[level] for level in LEVELS},
        "findings": rows,
    }


def location(row):
    path = row.get("file") or row.get("path") or ""
    for key in ("line", "column"):
        if key in row:
            path += (":" if path else key + " ") + str(row[key])
    parts = [row.get("asset"), row.get("service"), path, row.get("location")]
    if "block" in row:
        parts.append(f"block {row['block']}")
    return " / ".join(_text(s) for s in parts if s) or "Location missing"


def _quote(value):
    # Code spans keep untrusted titles, markup and links inert in Markdown.
    line = "".join(c for c in _text(value) if unicodedata.category(c) != "Cf" and c.isprintable())
    fence = "`" * (max((len(run) for run in re.findall(r"`+", line)), default=0) + 1)
    return f"{fence} {line} {fence}"


def markdown(report):
    rows = report["findings"]
    def number(count, noun):
        return f"{count} {noun}" + ("" if count == 1 else "s")

    lines = ["# Sentinel review", "",
             f"{number(report['received'], 'record')} · {number(report['duplicates'], 'duplicate')} merged · "
             f"{number(len(rows), 'item')} to review", ""]
    if report["status"] == "partial":
        lines += ["**Incomplete source run. Review the missing data before drawing conclusions.**", ""]
    if not rows:
        lines += ["The supplied report contains no findings. Coverage is unknown.", ""]
    else:
        lines += [" · ".join(f"{number} {level.lower()}" for level, number in
                            report["counts"].items() if number), ""]
    if "draft" in report:
        lines += ["## AI draft for review", "", _quote(report["draft"]["text"]), "",
                  "Model — " + _quote(report["draft"]["model"]), ""]
    for i, item in enumerate(rows, 1):
        lines += [f"## {i}. {item['severity']} · {_quote(item['title'])}", "",
                  f"- Location — {_quote(location(item))}"]
        for field, label in (("rule_id", "Rule"), ("cwe", "CWE"), ("description", "Evidence")):
            if item.get(field):
                lines.append(f"- {label} — {_quote(item[field])}")
        lines += ["- Owner — " + (_quote(item["owner"]) if item.get("owner") else "Unassigned"),
                  "- Suggested action — " + (_quote(item["remediation"]) if item.get("remediation")
                                             else "Confirm scope with the owner and record a fix."),
                  ""]
    lines.append("Based on supplied findings only. Review suggestions before acting. No changes were made.")
    return "\n".join(lines) + "\n"


def draft_summary(report, model):
    """Ask a local Ollama service to summarize aggregate counts, never raw findings."""
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.:/-]{0,127}", model):
        raise ValueError("Invalid model name")
    stats = {level: report["counts"][level] for level in LEVELS}
    stats["UNASSIGNED"] = sum(not r.get("owner") for r in report["findings"])
    stats["INCOMPLETE"] = report["status"] == "partial"
    request = {
        "model": model,
        "stream": False,
        "options": {"temperature": 0, "num_predict": 140},
        "prompt": (
            "Write one short draft for the team lead on what to review first. "
            "Use only these severity counts and ownership totals. Unassigned is a subset. "
            "Never claim that any fix was made or that the system is safe. "
            "Mention incomplete coverage if applicable. " + json.dumps(stats)
        ),
    }
    conn = http.client.HTTPConnection("127.0.0.1", 11434, timeout=20)
    try:
        conn.request("POST", "/api/generate", json.dumps(request), {"Content-Type": "application/json"})
        result = conn.getresponse()
        if result.status != 200:
            raise ValueError("Ollama did not return a successful response")
        raw = result.read(65537)
        if len(raw) > 65536:
            raise ValueError("Ollama response too large")
        payload = json.loads(raw)
        if not isinstance(payload, dict) or payload.get("done") is not True or payload.get("error"):
            raise ValueError("Incomplete Ollama response")
        text = payload.get("response")
        if not isinstance(text, str) or not text.strip() or len(text) > 1600:
            raise ValueError("Invalid Ollama summary")
        return {"provider": "ollama", "model": model, "text": _text(text)}
    finally:
        conn.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="UTF-8 JSON file with findings")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    parser.add_argument("--ollama-model", help="Opt in to a draft from local Ollama using totals only")
    args = parser.parse_args(argv)
    try:
        if not args.input.is_file():
            raise ValueError("Expected a regular input file")
        with args.input.open("rb") as fh:
            data = fh.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise ValueError("Input exceeds 2 MiB")
        report = summarize(json.loads(data.decode("utf-8-sig")))
    except (OSError, ValueError, RecursionError) as exc:
        parser.error(str(exc))
    if args.ollama_model and report["findings"]:
        try:
            report["draft"] = draft_summary(report, args.ollama_model)
        except (OSError, ValueError, RecursionError, http.client.HTTPException):
            print("AI draft unavailable. Returning the deterministic report.", file=sys.stderr)
    output = json.dumps(report, indent=2, ensure_ascii=False) + "\n" if args.format == "json" else markdown(report)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    sys.stdout.write(output)


if __name__ == "__main__":
    main()
