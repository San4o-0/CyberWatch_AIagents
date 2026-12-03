"""Generate deterministic offline fixtures for CI.

These are fixture responses shaped like the real MCP tool outputs.  When real
API keys are available, replace them with recordings captured by the live run.
"""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
DATASETS = ROOT / "datasets"
RECORDINGS = ROOT / "recordings"


def read_jsonl(path: Path) -> list[dict[str, object]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def write_jsonl(path: Path, rows: list[dict[str, object]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "\n".join(json.dumps(row, ensure_ascii=False) for row in rows) + "\n",
        encoding="utf-8",
    )


def main() -> None:
    urls = read_jsonl(DATASETS / "urls.jsonl")
    url_recordings: list[dict[str, object]] = []
    for row in urls:
        url = str(row["url"])
        label = str(row["label"])
        malicious = label == "malicious"
        host = urlsplit(url).hostname or ""
        url_recordings.append(
            {
                "id": row["id"],
                "vt_url_report": {
                    "found": True,
                    "malicious": 5 if malicious else 0,
                    "suspicious": 0,
                    "harmless": 60 if not malicious else 55,
                    "last_analysis_date": "2026-11-01T00:00:00Z",
                },
                "urlscan_search": {
                    "found": True,
                    "results": [
                        {
                            "uuid": f"00000000-0000-0000-0000-{str(row['id'])[1:].zfill(12)}",
                            "malicious": malicious,
                            "score": 90 if malicious else 0,
                        }
                    ],
                },
                "vt_domain_report": {
                    "found": True,
                    "creation_date": "2015-01-01T00:00:00Z",
                    "last_https_certificate": {"not_before": "2025-01-01T00:00:00Z"},
                },
                "domain_rdap": {"found": True, "registered_at": "2015-01-01T00:00:00Z"},
                "domain_dns": {
                    "found": True,
                    "records": {"A": ["93.184.216.34"], "MX": [], "NS": []},
                },
                "host": host,
            }
        )
    write_jsonl(RECORDINGS / "urls.jsonl", url_recordings)

    hibp = read_jsonl(DATASETS / "hibp.jsonl")
    hibp_recordings: list[dict[str, object]] = []
    for row in hibp:
        found = bool(row["expected_found"])
        breaches = (
            [
                {
                    "name": "ExampleBreach",
                    "breach_date": "2024-01-01",
                    "data_classes": ["Email addresses", "Passwords"],
                }
            ]
            if found
            else []
        )
        hibp_recordings.append(
            {
                "id": row["id"],
                "response": {"found": found, "count": len(breaches), "breaches": breaches},
            }
        )
    write_jsonl(RECORDINGS / "hibp.jsonl", hibp_recordings)
    print(f"Wrote {len(url_recordings)} URL fixtures and {len(hibp_recordings)} HIBP fixtures")


if __name__ == "__main__":
    main()
