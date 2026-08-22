"""
epss.py: Crawler EPSS (Exploit Prediction Scoring System) dari FIRST.org.

Skor probabilitas (0-1) bahwa sebuah CVE akan dieksploitasi dalam 30 hari
ke depan, pelengkap CVSS (yang statis) dan CISA KEV (yang biner:
tereksploitasi atau belum). Dipublikasikan FIRST.org, "freely and openly
accessible" (tidak ada nama lisensi OSS formal per halaman resminya).

Pemakaian:
    python epss.py --out data/epss
"""
import argparse
import csv
import gzip
import io
import json
from pathlib import Path

import requests

EPSS_BULK_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"


def crawl(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)

    print(f"[epss] mengunduh {EPSS_BULK_URL}")
    resp = requests.get(EPSS_BULK_URL, timeout=60)
    resp.raise_for_status()

    raw_csv = gzip.decompress(resp.content).decode("utf-8")
    lines = raw_csv.splitlines()

    # Baris pertama adalah komentar metadata (#model_version:...,score_date:...)
    model_meta = lines[0].lstrip("#") if lines and lines[0].startswith("#") else ""
    reader = csv.DictReader(lines[1:])

    entries = []
    for row in reader:
        entries.append({
            "cve_id": row["cve"],
            "epss": float(row["epss"]),
            "percentile": float(row["percentile"]),
        })

    out_path = out_dir / "epss_scores.json"
    out_path.write_text(json.dumps(
        {"meta": model_meta, "count": len(entries), "scores": entries},
        ensure_ascii=False, indent=2,
    ))
    print(f"[epss] {len(entries)} skor CVE disimpan -> {out_path.name} ({model_meta})")


def main():
    ap = argparse.ArgumentParser(description="Crawl skor EPSS dari FIRST.org")
    ap.add_argument("--out", default="data/epss", help="Direktori output")
    args = ap.parse_args()
    crawl(Path(args.out))


if __name__ == "__main__":
    main()
