import json
import re
from pathlib import Path
from zipfile import ZipFile

from httpx import ASGITransport, AsyncClient

from api.index import app
from scripts.build_skill import build
from src.demo import render_page
from src.reporting import markdown, summarize

ROOT = Path(__file__).resolve().parents[1]


def test_demo_html_contains_only_prepared_sample_and_cli_markdown():
    html = render_page()
    assert "__SENTINEL_SAMPLE__" not in html
    bundle = json.loads(re.search(r'id="data">(.+?)</script>', html).group(1))
    assert bundle["report"] == summarize(bundle["input"])
    assert bundle["markdown"] == (ROOT / "examples/review.md").read_text(encoding="utf-8")
    assert len(bundle["locations"]) == len(bundle["report"]["findings"])
    assert "fetch(" not in html and "innerHTML" not in html


async def test_sample_api_has_no_analysis_routes():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        home = await client.get("/")
        assert home.status_code == 200 and home.text == render_page()
        assert (await client.get("/api/info")).json()["mode"] == "sample"
        assert (await client.get("/health")).json()["status"] == "ok"
        assert (await client.post("/analyze", json={})).status_code == 404


def test_reproducible_skill_without_unrelated_files(tmp_path):
    first = build(tmp_path / "first.zip")
    second = build(tmp_path / "second.zip")
    assert first.read_bytes() == second.read_bytes()
    with ZipFile(first) as archive:
        assert set(archive.namelist()) == {
            "SKILL.md", "scripts/report.py", "examples/findings.json", "examples/review.md"
        }
        assert archive.read("SKILL.md").startswith(b"---\nname: sentinel-report\ndescription:")
        assert archive.read("scripts/report.py").decode() == (ROOT / "src/reporting.py").read_text(encoding="utf-8")
        assert markdown(summarize(json.loads(archive.read("examples/findings.json")))) == (
            archive.read("examples/review.md").decode()
        )
