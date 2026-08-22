"""
nvd_cve.py — Crawler CVE + CVSS dari NVD API 2.0.

CVSS sudah termasuk dalam data NVD (field metrics.cvssMetricV31/V30/V2),
jadi tidak perlu crawler terpisah untuk CVSS.

Pemakaian:
    export NVD_API_KEY=xxxxx   # opsional, tanpa key rate limit lebih ketat
    python nvd_cve.py --out data/nvd --last-mod-days 30

Rate limit NVD: 5 req/30s tanpa API key, 50 req/30s dengan API key.
"""
import argparse
import json
import os
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests

NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE_SIZE = 2000


def fetch_page(start_index: int, api_key: str | None, params: dict) -> dict:
    headers = {"apiKey": api_key} if api_key else {}
    query = {"startIndex": start_index, "resultsPerPage": PAGE_SIZE, **params}
    resp = requests.get(NVD_BASE, headers=headers, params=query, timeout=60)
    resp.raise_for_status()
    return resp.json()


def crawl(out_dir: Path, api_key: str | None, last_mod_days: int | None) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    sleep_between = 6.5 if not api_key else 0.7  # jaga di bawah rate limit

    params = {}
    if last_mod_days:
        end = datetime.now(timezone.utc)
        start = end - timedelta(days=last_mod_days)
        # NVD API mensyaratkan offset dengan titik dua (+00:00), bukan format
        # %z bawaan Python (+0000) — request dengan +0000 ditolak (404).
        params["lastModStartDate"] = start.strftime("%Y-%m-%dT%H:%M:%S.000+00:00")
        params["lastModEndDate"] = end.strftime("%Y-%m-%dT%H:%M:%S.000+00:00")

    start_index = 0
    total = None
    page_num = 0
    while total is None or start_index < total:
        data = fetch_page(start_index, api_key, params)
        total = data.get("totalResults", 0)
        vulns = data.get("vulnerabilities", [])

        out_path = out_dir / f"cve_page_{page_num:04d}.json"
        out_path.write_text(json.dumps(vulns, ensure_ascii=False, indent=2))
        print(f"[nvd_cve] page {page_num}: {len(vulns)} item "
              f"(index {start_index}/{total}) -> {out_path.name}")

        start_index += PAGE_SIZE
        page_num += 1
        if start_index < total:
            time.sleep(sleep_between)

    print(f"[nvd_cve] selesai. total {total} CVE, {page_num} halaman -> {out_dir}")


def main():
    ap = argparse.ArgumentParser(description="Crawl CVE+CVSS dari NVD API 2.0")
    ap.add_argument("--out", default="data/nvd", help="Direktori output")
    ap.add_argument("--last-mod-days", type=int, default=None,
                     help="Hanya ambil CVE yang dimodifikasi N hari terakhir "
                          "(kosongkan untuk crawl seluruh database)")
    args = ap.parse_args()

    api_key = os.getenv("NVD_API_KEY")
    if not api_key:
        print("[nvd_cve] NVD_API_KEY tidak di-set — pakai rate limit tanpa key "
              "(5 req/30s, jauh lebih lambat).", file=sys.stderr)

    crawl(Path(args.out), api_key, args.last_mod_days)


if __name__ == "__main__":
    main()
