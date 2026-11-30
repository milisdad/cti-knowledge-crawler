"""
run_all.py: Jalankan seluruh crawler yang tersedia secara berurutan: NVD
(CVE+CVSS), MITRE ATT&CK, CWE, CAPEC, CISA KEV, EPSS, D3FEND, Atomic Red
Team, dan (opsional, besar) CISA Vulnrichment.

Pemakaian:
    python run_all.py --out data
    python run_all.py --out data --skip-vulnrichment  # lewati clone ~300 MB
"""
import argparse
from pathlib import Path

from crawlers import (
    atomic_red_team, attack, capec, cisa_kev, cwe, d3fend, epss, nvd_cve,
    vulnrichment,
)
from crawlers.env import API_KEY_HELP, get_nvd_api_key, load_dotenv


def main():
    ap = argparse.ArgumentParser(description="Jalankan semua crawler yang tersedia")
    ap.add_argument("--out", default="data", help="Direktori output dasar")
    ap.add_argument("--last-mod-days", type=int, default=None,
                     help="Batasi crawl CVE ke N hari terakhir (kosongkan = seluruh database)")
    ap.add_argument("--skip-vulnrichment", action="store_true",
                     help="Lewati CISA Vulnrichment (shallow clone ~300 MB, paling lambat)")
    ap.add_argument("--api-key", default=None, help=API_KEY_HELP)
    args = ap.parse_args()

    base = Path(args.out)
    load_dotenv()               # baca NVD_API_KEY dari .env bila ada
    api_key = get_nvd_api_key(args.api_key)

    print("=== NVD (CVE + CVSS) ===")
    nvd_cve.crawl(base / "nvd", api_key, args.last_mod_days)

    print("\n=== MITRE ATT&CK ===")
    attack.crawl(base / "attack")

    print("\n=== CWE ===")
    cwe.crawl(base / "cwe")

    print("\n=== CAPEC ===")
    capec.crawl(base / "capec")

    print("\n=== CISA KEV ===")
    cisa_kev.crawl(base / "cisa_kev")

    print("\n=== EPSS ===")
    epss.crawl(base / "epss")

    print("\n=== D3FEND ===")
    d3fend.crawl(base / "d3fend")

    print("\n=== Atomic Red Team ===")
    atomic_red_team.crawl(base / "atomic_red_team")

    if not args.skip_vulnrichment:
        print("\n=== CISA Vulnrichment (shallow clone, mungkin beberapa menit) ===")
        vulnrichment.crawl(base / "vulnrichment")
    else:
        print("\n=== CISA Vulnrichment dilewati (--skip-vulnrichment) ===")

    print("\nSelesai. Lihat README.md untuk sumber prioritas SEDANG/OPSIONAL "
          "(CPE, Sigma Rules, Snort Rules) yang belum diotomasi di sini.")


if __name__ == "__main__":
    main()
