"""
run_all.py: Jalankan seluruh crawler prioritas TINGGI secara berurutan:
NVD (CVE+CVSS), MITRE ATT&CK, CWE, CAPEC, CISA KEV.

Pemakaian:
    python run_all.py --out data
"""
import argparse
from pathlib import Path

from crawlers import attack, capec, cisa_kev, cwe, nvd_cve
import os


def main():
    ap = argparse.ArgumentParser(description="Jalankan semua crawler prioritas tinggi")
    ap.add_argument("--out", default="data", help="Direktori output dasar")
    ap.add_argument("--last-mod-days", type=int, default=None,
                     help="Batasi crawl CVE ke N hari terakhir (kosongkan = seluruh database)")
    args = ap.parse_args()

    base = Path(args.out)
    api_key = os.getenv("NVD_API_KEY")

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

    print("\nSelesai. Lihat README.md untuk sumber prioritas SEDANG/OPSIONAL "
          "(CPE, Sigma Rules, Snort Rules) yang belum diotomasi di sini.")


if __name__ == "__main__":
    main()
