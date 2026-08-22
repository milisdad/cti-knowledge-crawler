"""
capec.py — Crawler CAPEC (Common Attack Pattern Enumeration and
Classification) dari MITRE, XML lengkap, disederhanakan jadi daftar
attack pattern (ID, nama, deskripsi, likelihood, severity).

Pemakaian:
    python capec.py --out data/capec
"""
import argparse
import json
from pathlib import Path
from xml.etree import ElementTree as ET

import requests

CAPEC_XML_URL = "https://capec.mitre.org/data/xml/capec_latest.xml"


def local_tag(elem) -> str:
    return elem.tag.rsplit("}", 1)[-1]


def text_of(elem) -> str:
    if elem is None:
        return ""
    return "".join(elem.itertext()).strip()


def extract_pattern(elem) -> dict:
    data = {
        "capec_id": "CAPEC-" + elem.attrib.get("ID", ""),
        "name": elem.attrib.get("Name", ""),
        "abstraction": elem.attrib.get("Abstraction", ""),
        "status": elem.attrib.get("Status", ""),
        "likelihood_of_attack": "",
        "typical_severity": "",
        "description": "",
    }
    for child in elem:
        tag = local_tag(child)
        if tag == "Description":
            data["description"] = text_of(child)
        elif tag == "Likelihood_Of_Attack":
            data["likelihood_of_attack"] = text_of(child)
        elif tag == "Typical_Severity":
            data["typical_severity"] = text_of(child)
    return data


def crawl(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)

    print(f"[capec] mengunduh {CAPEC_XML_URL}")
    resp = requests.get(CAPEC_XML_URL, timeout=60)
    resp.raise_for_status()

    root = ET.fromstring(resp.content)

    patterns = []
    for elem in root.iter():
        if local_tag(elem) == "Attack_Pattern":
            patterns.append(extract_pattern(elem))
    patterns.sort(key=lambda p: int(p["capec_id"].split("-")[1]))

    out_path = out_dir / "attack_patterns.json"
    out_path.write_text(json.dumps(patterns, ensure_ascii=False, indent=2))
    print(f"[capec] {len(patterns)} attack pattern disederhanakan -> {out_path.name}")


def main():
    ap = argparse.ArgumentParser(description="Crawl CAPEC dari MITRE")
    ap.add_argument("--out", default="data/capec", help="Direktori output")
    args = ap.parse_args()
    crawl(Path(args.out))


if __name__ == "__main__":
    main()
