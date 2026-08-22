"""
cwe.py — Crawler CWE (Common Weakness Enumeration) dari MITRE, XML lengkap,
disederhanakan jadi daftar weakness (ID, nama, deskripsi, severity mapping).

Pemakaian:
    python cwe.py --out data/cwe
"""
import argparse
import io
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

import requests

CWE_ZIP_URL = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"


def local_tag(elem) -> str:
    """Nama tag tanpa namespace, mis. '{http://...}Weakness' -> 'Weakness'."""
    return elem.tag.rsplit("}", 1)[-1]


def text_of(elem) -> str:
    if elem is None:
        return ""
    return "".join(elem.itertext()).strip()


def extract_weakness(elem) -> dict:
    data = {
        "cwe_id": "CWE-" + elem.attrib.get("ID", ""),
        "name": elem.attrib.get("Name", ""),
        "abstraction": elem.attrib.get("Abstraction", ""),
        "status": elem.attrib.get("Status", ""),
        "description": "",
    }
    for child in elem:
        if local_tag(child) == "Description":
            data["description"] = text_of(child)
            break
    return data


def crawl(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)

    print(f"[cwe] mengunduh {CWE_ZIP_URL}")
    resp = requests.get(CWE_ZIP_URL, timeout=60)
    resp.raise_for_status()

    with zipfile.ZipFile(io.BytesIO(resp.content)) as zf:
        xml_names = [n for n in zf.namelist() if n.endswith(".xml")]
        if not xml_names:
            raise RuntimeError("Tidak ada file .xml di dalam zip CWE")
        xml_bytes = zf.read(xml_names[0])

    root = ET.fromstring(xml_bytes)

    weaknesses = []
    for elem in root.iter():
        if local_tag(elem) == "Weakness":
            weaknesses.append(extract_weakness(elem))
    weaknesses.sort(key=lambda w: int(w["cwe_id"].split("-")[1]))

    out_path = out_dir / "weaknesses.json"
    import json
    out_path.write_text(json.dumps(weaknesses, ensure_ascii=False, indent=2))
    print(f"[cwe] {len(weaknesses)} weakness disederhanakan -> {out_path.name}")


def main():
    ap = argparse.ArgumentParser(description="Crawl CWE dari MITRE")
    ap.add_argument("--out", default="data/cwe", help="Direktori output")
    args = ap.parse_args()
    crawl(Path(args.out))


if __name__ == "__main__":
    main()
