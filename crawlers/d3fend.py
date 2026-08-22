"""
d3fend.py: Crawler MITRE D3FEND, ontologi teknik pertahanan (defensive
countermeasure) yang memetakan langsung ke technique ID MITRE ATT&CK.

Pelengkap crawlers/attack.py (yang sisi ofensif): D3FEND menjawab
"bagaimana bertahan dari technique X", cocok untuk memperkaya bagian
rekomendasi tindakan di output LLM. Didanai kontrak pemerintah AS, kode
diterbitkan sebagai open source (github.com/d3fend).

Pemakaian:
    python d3fend.py --out data/d3fend
"""
import argparse
import csv
import io
import json
from collections import defaultdict
from pathlib import Path

import requests

D3FEND_MAPPINGS_CSV_URL = (
    "https://d3fend.mitre.org/api/ontology/inference/d3fend-full-mappings.csv"
)


def crawl(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)

    print(f"[d3fend] mengunduh {D3FEND_MAPPINGS_CSV_URL}")
    resp = requests.get(D3FEND_MAPPINGS_CSV_URL, timeout=60)
    resp.raise_for_status()

    reader = csv.DictReader(io.StringIO(resp.text))

    # Kumpulkan per technique ATT&CK: daftar teknik defensif D3FEND yang relevan.
    by_attack_technique = defaultdict(lambda: {
        "attack_technique_id": "",
        "attack_technique_name": "",
        "defend_techniques": set(),
    })

    rows = 0
    for row in reader:
        rows += 1
        tid = row.get("off_tech_id", "")
        if not tid:
            continue
        entry = by_attack_technique[tid]
        entry["attack_technique_id"] = tid
        entry["attack_technique_name"] = row.get("off_tech_label", "")
        def_label = row.get("def_tech_label", "")
        def_tactic = row.get("def_tactic_label", "")
        if def_label:
            entry["defend_techniques"].add(f"{def_label} ({def_tactic})" if def_tactic else def_label)

    mappings = []
    for tid, entry in sorted(by_attack_technique.items()):
        mappings.append({
            "attack_technique_id": entry["attack_technique_id"],
            "attack_technique_name": entry["attack_technique_name"],
            "defend_techniques": sorted(entry["defend_techniques"]),
        })

    out_path = out_dir / "attack_to_defend.json"
    out_path.write_text(json.dumps(mappings, ensure_ascii=False, indent=2))
    print(f"[d3fend] {rows} baris mapping -> {len(mappings)} technique ATT&CK "
          f"dengan padanan defensif -> {out_path.name}")


def main():
    ap = argparse.ArgumentParser(description="Crawl mapping ATT&CK ke D3FEND")
    ap.add_argument("--out", default="data/d3fend", help="Direktori output")
    args = ap.parse_args()
    crawl(Path(args.out))


if __name__ == "__main__":
    main()
