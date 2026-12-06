"""
nvd_cve.py: Crawler CVE + CVSS dari NVD API 2.0.

CVSS sudah termasuk dalam data NVD (field metrics.cvssMetricV31/V30/V2),
jadi tidak perlu crawler terpisah untuk CVSS.

Pemakaian:
    python -m crawlers.nvd_cve --out data/nvd --last-mod-days 30

API key diisi di konstanta NVD_API_KEY di bawah. Bila konstanta kosong,
dipakai variabel lingkungan NVD_API_KEY, lalu berkas .env.

Kepatuhan terhadap ketentuan NVD API 2.0
(https://nvd.nist.gov/developers/start-here):
- API key dikirim lewat header `apiKey`, tidak lewat URL, dan tidak pernah
  dicetak ke log.
- Rate limit: 5 request/30 detik tanpa key, 50 request/30 detik dengan key.
- Rentang lastModStartDate/lastModEndDate maksimal 120 hari berturut-turut;
  rentang yang lebih panjang dipecah otomatis menjadi beberapa jendela.
- resultsPerPage maksimal 2000.
- Respons 403/429/5xx (pembatasan rate atau gangguan server) dicoba ulang
  dengan jeda bertahap; pesan galat NVD (header `message`) ditampilkan.
- Atribusi: "This product uses data from the NVD API but is not endorsed
  or certified by the NVD."
"""
import argparse
import json
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests

from crawlers.env import get_nvd_api_key, load_dotenv

# ---------------------------------------------------------------------------
# NVD API key (opsional). Isi di sini, misalnya:
#     NVD_API_KEY = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
# Daftar gratis: https://nvd.nist.gov/developers/request-an-api-key
# Bila dikosongkan (""), dipakai variabel lingkungan NVD_API_KEY, lalu .env.
# PERHATIAN: repo ini publik. Jangan commit/push berkas ini dengan key terisi.
# ---------------------------------------------------------------------------
NVD_API_KEY = ""

NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE_SIZE = 2000            # batas maksimum resultsPerPage NVD
MAX_RANGE_DAYS = 120        # batas maksimum rentang tanggal NVD
SLEEP_NO_KEY = 6.5          # 5 req/30 detik -> minimal 6 detik per request
SLEEP_WITH_KEY = 0.7        # 50 req/30 detik -> minimal 0,6 detik per request
RETRY_STATUS = {403, 429, 500, 502, 503, 504}
MAX_RETRIES = 5
ATTRIBUTION = ("This product uses data from the NVD API but is not endorsed "
               "or certified by the NVD.")


def nvd_timestamp(dt: datetime) -> str:
    # NVD mensyaratkan offset dengan titik dua (+00:00), bukan format %z
    # bawaan Python (+0000): request dengan +0000 ditolak (404).
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000+00:00")


def date_windows(start: datetime, end: datetime) -> list[tuple[datetime, datetime]]:
    """Pecah [start, end] menjadi jendela <= MAX_RANGE_DAYS hari."""
    windows = []
    cursor = start
    while cursor < end:
        window_end = min(cursor + timedelta(days=MAX_RANGE_DAYS), end)
        windows.append((cursor, window_end))
        cursor = window_end
    return windows


def fetch_page(session: requests.Session, start_index: int, params: dict,
               base_sleep: float) -> dict:
    query = {"startIndex": start_index, "resultsPerPage": PAGE_SIZE, **params}
    for attempt in range(1, MAX_RETRIES + 1):
        try:
            resp = session.get(NVD_BASE, params=query, timeout=120)
        except (requests.Timeout, requests.ConnectionError) as exc:
            if attempt == MAX_RETRIES:
                raise
            wait = max(base_sleep, 6.0) * (2 ** (attempt - 1))
            print(f"[nvd_cve] {type(exc).__name__} (percobaan {attempt}/{MAX_RETRIES}), "
                  f"tunggu {wait:.0f} detik", file=sys.stderr)
            time.sleep(wait)
            continue
        if resp.status_code == 200:
            return resp.json()

        nvd_msg = resp.headers.get("message", "").strip().rstrip(".")
        if resp.status_code in RETRY_STATUS and attempt < MAX_RETRIES:
            wait = max(base_sleep, 6.0) * (2 ** (attempt - 1))
            print(f"[nvd_cve] HTTP {resp.status_code} {nvd_msg} "
                  f"(percobaan {attempt}/{MAX_RETRIES}), tunggu {wait:.0f} detik",
                  file=sys.stderr)
            time.sleep(wait)
            continue

        hint = ""
        if resp.status_code in (401, 403, 404) and "apiKey" in session.headers:
            hint = " Periksa NVD_API_KEY: key mungkin salah, belum aktif, atau dicabut."
        raise RuntimeError(
            f"NVD API menolak request (HTTP {resp.status_code}): "
            f"{nvd_msg or resp.reason}.{hint}"
        )
    raise RuntimeError("NVD API gagal setelah percobaan ulang maksimum")


def crawl(out_dir: Path, api_key: str | None, last_mod_days: int | None,
          start_page: int = 0) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    sleep_between = SLEEP_WITH_KEY if api_key else SLEEP_NO_KEY

    session = requests.Session()
    session.headers["User-Agent"] = "cti-knowledge-crawler"
    if api_key:
        session.headers["apiKey"] = api_key
        print("[nvd_cve] NVD_API_KEY terpasang (50 req/30 detik)")
    else:
        print("[nvd_cve] NVD_API_KEY tidak di-set, pakai rate limit tanpa key "
              "(5 req/30 detik, jauh lebih lambat).", file=sys.stderr)
    print(f"[nvd_cve] {ATTRIBUTION}")

    if last_mod_days:
        end = datetime.now(timezone.utc)
        start = end - timedelta(days=last_mod_days)
        windows = [{"lastModStartDate": nvd_timestamp(s),
                    "lastModEndDate": nvd_timestamp(e)}
                   for s, e in date_windows(start, end)]
        if len(windows) > 1:
            print(f"[nvd_cve] rentang {last_mod_days} hari dipecah menjadi "
                  f"{len(windows)} jendela <= {MAX_RANGE_DAYS} hari")
    else:
        windows = [{}]  # tanpa filter tanggal = seluruh database

    # start_page: lanjutkan crawl penuh yang terputus (hanya tanpa filter tanggal,
    # karena di mode itu halaman N selalu = startIndex N * PAGE_SIZE).
    if start_page and windows != [{}]:
        raise ValueError("--start-page hanya untuk crawl penuh (tanpa --last-mod-days)")
    page_num = start_page
    grand_total = 0
    first_request = True
    for w_idx, params in enumerate(windows):
        start_index = start_page * PAGE_SIZE
        total = None
        while total is None or start_index < total:
            if not first_request:
                time.sleep(sleep_between)
            first_request = False

            data = fetch_page(session, start_index, params, sleep_between)
            total = data.get("totalResults", 0)
            vulns = data.get("vulnerabilities", [])

            out_path = out_dir / f"cve_page_{page_num:04d}.json"
            out_path.write_text(json.dumps(vulns, ensure_ascii=False, indent=2))
            print(f"[nvd_cve] jendela {w_idx + 1}/{len(windows)} page {page_num}: "
                  f"{len(vulns)} item (index {start_index}/{total}) -> {out_path.name}")

            start_index += PAGE_SIZE
            page_num += 1
        grand_total += total or 0

    print(f"[nvd_cve] selesai. total {grand_total} CVE, {page_num} halaman -> {out_dir}")


def main():
    ap = argparse.ArgumentParser(description="Crawl CVE+CVSS dari NVD API 2.0")
    ap.add_argument("--out", default="data/nvd", help="Direktori output")
    ap.add_argument("--last-mod-days", type=int, default=None,
                     help="Hanya ambil CVE yang dimodifikasi N hari terakhir "
                          "(kosongkan untuk crawl seluruh database; rentang "
                          f"> {MAX_RANGE_DAYS} hari dipecah otomatis)")
    ap.add_argument("--start-page", type=int, default=0,
                    help="Lanjutkan crawl penuh yang terputus mulai halaman ini")
    args = ap.parse_args()

    load_dotenv()
    try:
        crawl(Path(args.out), get_nvd_api_key(NVD_API_KEY), args.last_mod_days, args.start_page)
    except RuntimeError as exc:
        sys.exit(f"[nvd_cve] {exc}")


if __name__ == "__main__":
    main()
