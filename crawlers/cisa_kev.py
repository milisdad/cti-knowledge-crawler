"""
cisa_kev.py: Crawler katalog CISA Known Exploited Vulnerabilities (KEV).

Berisi CVE yang TERBUKTI dieksploitasi aktif di lapangan (bukan skor
statis seperti CVSS), diterbitkan CISA sebagai karya pemerintah AS
(public domain domestik). Melengkapi crawlers/nvd_cve.py untuk sinyal
prioritas yang lebih tajam daripada severity/CVSS saja.

Pemakaian:
    python cisa_kev.py --out data/cisa_kev
"""
import argparse
import json
from pathlib import Path

import requests

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def extract_entry(v: dict) -> dict:
    return {
        "cve_id": v.get("cveID"),
        "vendor_project": v.get("vendorProject"),
        "product": v.get("product"),
        "vulnerability_name": v.get("vulnerabilityName"),
        "date_added": v.get("dateAdded"),
        "short_description": v.get("shortDescription"),
        "required_action": v.get("requiredAction"),
        "due_date": v.get("dueDate"),
        "known_ransomware_campaign_use": v.get("knownRansomwareCampaignUse"),
        "cwes": v.get("cwes", []),
    }


def crawl(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)

    print(f"[cisa_kev] mengunduh {KEV_URL}")
    resp = requests.get(KEV_URL, timeout=60)
    resp.raise_for_status()
    data = resp.json()

    raw_path = out_dir / "known_exploited_vulnerabilities.json"
    raw_path.write_text(json.dumps(data, ensure_ascii=False, indent=2))
    print(f"[cisa_kev] katalog mentah disimpan -> {raw_path.name} "
          f"(versi {data.get('catalogVersion')}, {data.get('count')} entri)")

    entries = [extract_entry(v) for v in data.get("vulnerabilities", [])]
    simplified_path = out_dir / "kev_entries.json"
    simplified_path.write_text(json.dumps(entries, ensure_ascii=False, indent=2))
    print(f"[cisa_kev] {len(entries)} entri disederhanakan -> {simplified_path.name}")


def main():
    ap = argparse.ArgumentParser(description="Crawl katalog CISA Known Exploited Vulnerabilities")
    ap.add_argument("--out", default="data/cisa_kev", help="Direktori output")
    args = ap.parse_args()
    crawl(Path(args.out))


if __name__ == "__main__":
    main()
