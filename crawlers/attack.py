"""
attack.py — Crawler MITRE ATT&CK (Enterprise) dalam format STIX 2.1,
disederhanakan jadi daftar technique yang mudah dikonsumsi (mis. untuk
konteks LLM), mengikuti pendekatan Kurniawan (2021) yang memakai Enterprise
ATT&CK sebagai sumber utama.

Pemakaian:
    python attack.py --out data/attack
"""
import argparse
import json
from pathlib import Path

import requests

ATTACK_URL = (
    "https://raw.githubusercontent.com/mitre/cti/master/"
    "enterprise-attack/enterprise-attack.json"
)


def extract_technique(obj: dict) -> dict | None:
    if obj.get("type") != "attack-pattern":
        return None
    if obj.get("revoked") or obj.get("x_mitre_deprecated"):
        return None

    technique_id = None
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            technique_id = ref.get("external_id")
            break
    if not technique_id:
        return None

    tactics = [phase["phase_name"] for phase in obj.get("kill_chain_phases", [])
               if phase.get("kill_chain_name") == "mitre-attack"]

    return {
        "technique_id": technique_id,
        "name": obj.get("name"),
        "description": (obj.get("description") or "").strip(),
        "tactics": tactics,
        "platforms": obj.get("x_mitre_platforms", []),
        "is_subtechnique": obj.get("x_mitre_is_subtechnique", False),
    }


def crawl(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)

    print(f"[attack] mengunduh {ATTACK_URL}")
    resp = requests.get(ATTACK_URL, timeout=60)
    resp.raise_for_status()
    bundle = resp.json()

    raw_path = out_dir / "enterprise-attack.json"
    raw_path.write_text(json.dumps(bundle, ensure_ascii=False))
    print(f"[attack] STIX bundle mentah disimpan -> {raw_path.name}")

    techniques = []
    for obj in bundle.get("objects", []):
        t = extract_technique(obj)
        if t:
            techniques.append(t)
    techniques.sort(key=lambda t: t["technique_id"])

    simplified_path = out_dir / "techniques.json"
    simplified_path.write_text(json.dumps(techniques, ensure_ascii=False, indent=2))
    print(f"[attack] {len(techniques)} technique disederhanakan -> {simplified_path.name}")


def main():
    ap = argparse.ArgumentParser(description="Crawl MITRE ATT&CK Enterprise")
    ap.add_argument("--out", default="data/attack", help="Direktori output")
    args = ap.parse_args()
    crawl(Path(args.out))


if __name__ == "__main__":
    main()
