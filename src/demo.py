"""Render the bundled sample with the exact same pipeline as the CLI."""

import json
import sys
from pathlib import Path

from src.reporting import location, markdown, summarize

ASSETS = Path(__file__).with_name("api")


def render_page():
    raw = json.loads((ASSETS / "findings.json").read_text(encoding="utf-8"))
    report = summarize(raw)
    demo = {"report": report, "input": raw, "markdown": markdown(report),
            "locations": [location(item) for item in report["findings"]]}
    template = (ASSETS / "landing_page.html").read_text(encoding="utf-8")
    # Keep any markup in the fixture inside the JSON text node.
    data = json.dumps(demo, ensure_ascii=True).replace("<", r"\u003c")
    return template.replace("__SENTINEL_SAMPLE__", data)


if __name__ == "__main__":
    sys.stdout.buffer.write(render_page().encode("utf-8"))
