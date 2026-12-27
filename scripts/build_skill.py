"""Build a reproducible, allow-listed archive for reviewing supplied JSON records."""

from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
FILES = {
    "SKILL.md": "skills/sentinel-report/SKILL.md",
    "scripts/report.py": "src/reporting.py",
    "examples/findings.json": "src/api/findings.json",
    "examples/review.md": "examples/review.md",
}


def build(target):
    target.parent.mkdir(exist_ok=True, parents=True)
    with ZipFile(target, "w") as archive:
        for name, relative in FILES.items():
            item = ZipInfo(name)
            item.create_system = 3
            item.external_attr = 0o100644 << 16
            data = (ROOT / relative).read_text(encoding="utf-8").encode("utf-8")
            archive.writestr(item, data, compress_type=ZIP_DEFLATED)
    return target


if __name__ == "__main__":
    print(build(ROOT / "dist" / "sentinel-report.zip"))
