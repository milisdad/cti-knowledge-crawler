"""
d3fend.py: Crawler MITRE D3FEND, ontologi teknik pertahanan (defensive
countermeasure) yang memetakan langsung ke technique ID MITRE ATT&CK.

Pelengkap crawlers/attack.py (yang sisi ofensif): D3FEND menjawab
"bagaimana bertahan dari technique X", cocok untuk memperkaya bagian
rekomendasi tindakan di output LLM. Didanai kontrak pemerintah AS, kode
diterbitkan sebagai open source (github.com/d3fend).

Endpoint CSV mapping penuh (api/ontology/inference/d3fend-full-mappings.csv)
sudah tidak tersedia (HTTP 404, dicek 2026-12-06). Crawler ini memakai API
per technique ATT&CK:
    https://d3fend.mitre.org/api/offensive-technique/attack/<ID>.json
Daftar technique ID diambil dari keluaran crawlers/attack.py
(data/attack/techniques.json), jadi jalankan attack.py lebih dulu.

Pemakaian:
    python -m crawlers.d3fend --out data/d3fend --attack data/attack/techniques.json
"""
import argparse
import json
import time
from pathlib import Path

import requests

D3FEND_TECHNIQUE_API = "https://d3fend.mitre.org/api/offensive-technique/attack/{tid}.json"
SLEEP_BETWEEN = 0.3  # sopan terhadap server D3FEND


def _val(binding: dict, key: str) -> str:
    return binding.get(key, {}).get("value", "")


def fetch_technique(session: requests.Session, tid: str, retries: int = 3) -> list[dict]:
    url = D3FEND_TECHNIQUE_API.format(tid=tid)
    for attempt in range(1, retries + 1):
        try:
            resp = session.get(url, timeout=60)
            if resp.status_code == 404:
                return []
            resp.raise_for_status()
            return resp.json().get("off_to_def", {}).get("results", {}).get("bindings", [])
        except (requests.RequestException, ValueError) as exc:
            if attempt == retries:
                print(f"[d3fend] gagal {tid}: {exc}")
                return []
            time.sleep(2 * attempt)
    return []


def crawl(out_dir: Path, attack_techniques: Path | None = None) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    attack_techniques = attack_techniques or out_dir.parent / "attack" / "techniques.json"
    if not attack_techniques.exists():
        raise FileNotFoundError(
            f"{attack_techniques} tidak ada; jalankan crawlers/attack.py lebih dulu")

    techniques = json.loads(attack_techniques.read_text())
    session = requests.Session()
    session.headers["User-Agent"] = "cti-knowledge-crawler"

    mappings, rows = [], 0
    print(f"[d3fend] mengkueri {len(techniques)} technique ATT&CK ke API D3FEND")
    for i, tech in enumerate(techniques, 1):
        tid = tech["technique_id"]
        bindings = fetch_technique(session, tid)
        time.sleep(SLEEP_BETWEEN)
        if i % 100 == 0:
            print(f"[d3fend] {i}/{len(techniques)}")
        if not bindings:
            continue
        rows += len(bindings)
        labels, details = set(), {}
        for b in bindings:
            label, tactic, did = (_val(b, "def_tech_label"), _val(b, "def_tactic_label"),
                                  _val(b, "def_tech_id"))
            if not label:
                continue
            labels.add(f"{label} ({tactic})" if tactic else label)
            d = details.setdefault(did or label, {
                "defend_id": did, "defend_label": label, "defend_tactic": tactic,
                "artifacts": set()})
            art = _val(b, "def_artifact_label")
            if art:
                d["artifacts"].add(art)
        if not labels:
            continue
        mappings.append({
            "attack_technique_id": tid,
            "attack_technique_name": tech.get("name", ""),
            "defend_techniques": sorted(labels),
            "defend_details": [
                {**d, "artifacts": sorted(d["artifacts"])}
                for _, d in sorted(details.items())],
        })

    out_path = out_dir / "attack_to_defend.json"
    out_path.write_text(json.dumps(mappings, ensure_ascii=False, indent=2))
    print(f"[d3fend] {rows} baris mapping -> {len(mappings)} technique ATT&CK "
          f"dengan padanan defensif -> {out_path.name}")


def main():
    ap = argparse.ArgumentParser(description="Crawl mapping ATT&CK ke D3FEND")
    ap.add_argument("--out", default="data/d3fend", help="Direktori output")
    ap.add_argument("--attack", default=None,
                    help="techniques.json hasil crawlers/attack.py "
                         "(default: <out>/../attack/techniques.json)")
    args = ap.parse_args()
    crawl(Path(args.out), Path(args.attack) if args.attack else None)


if __name__ == "__main__":
    main()
