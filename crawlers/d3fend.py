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

Selain mapping, crawler mengunduh ontologi D3FEND (JSON-LD, satu file):
    https://d3fend.mitre.org/ontologies/d3fend.json
dan meringkas setiap teknik pertahanan (ID D3-*) menjadi d3fend_techniques.json:
definisi, bagian "How it works" dari artikel KB, sinonim, induk, taktik
(Model/Harden/Detect/Isolate/Deceive/Evict/Restore) dan artefak yang disentuh.
Teknik analitik matematis (ID D3A-*) dilewati karena bukan countermeasure.

Pemakaian:
    python -m crawlers.d3fend --out data/d3fend --attack data/attack/techniques.json
    python -m crawlers.d3fend --out data/d3fend --only-ontology
"""
import argparse
import json
import time
from pathlib import Path

import requests

D3FEND_TECHNIQUE_API = "https://d3fend.mitre.org/api/offensive-technique/attack/{tid}.json"
D3FEND_ONTOLOGY = "https://d3fend.mitre.org/ontologies/d3fend.json"
# Kunci ontologi yang bukan relasi teknik -> artefak
NON_RELATION = {"@id", "@type", "rdfs:label", "rdfs:subClassOf", "rdfs:seeAlso",
                "rdfs:isDefinedBy", "d3f:d3fend-id", "d3f:definition", "d3f:kb-article",
                "d3f:kb-reference", "d3f:synonym", "d3f:enables"}
HOW_IT_WORKS_LIMIT = 1500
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


def _ids(value) -> list[str]:
    """Nilai JSON-LD (dict/list/str) -> daftar @id, tanpa blank node."""
    items = value if isinstance(value, list) else [value]
    out = []
    for v in items:
        i = v.get("@id", "") if isinstance(v, dict) else ""
        if i and not i.startswith("_:"):
            out.append(i)
    return out


def _text(value) -> str:
    if isinstance(value, list):
        return "\n".join(_text(v) for v in value)
    if isinstance(value, dict):
        return str(value.get("@value", ""))
    return str(value or "")


def _how_it_works(article: str) -> str:
    """Bagian '## How it works' dari artikel KB (atau awal artikel bila tak ada)."""
    if not article:
        return ""
    lines, keep, seen = article.split("\n"), [], False
    for line in lines:
        if line.startswith("## "):
            if seen:
                break
            seen = line.strip().lower() == "## how it works"
            continue
        if seen:
            keep.append(line)
    text = "\n".join(keep).strip() if keep else article.strip()
    return text[:HOW_IT_WORKS_LIMIT].rsplit(" ", 1)[0] + " ..." if len(text) > HOW_IT_WORKS_LIMIT else text


def crawl_ontology(out_dir: Path, session: requests.Session | None = None) -> None:
    """Ringkas ontologi D3FEND menjadi daftar teknik pertahanan D3-*."""
    out_dir.mkdir(parents=True, exist_ok=True)
    session = session or requests.Session()
    session.headers.setdefault("User-Agent", "cti-knowledge-crawler")
    resp = session.get(D3FEND_ONTOLOGY, timeout=180)
    resp.raise_for_status()
    graph = resp.json()["@graph"]
    by_id = {n["@id"]: n for n in graph if "@id" in n}
    version = next((n.get("owl:versionInfo") for n in graph if "owl:versionInfo" in n), "")

    def label(iri: str) -> str:
        return _text(by_id.get(iri, {}).get("rdfs:label")) or iri.split(":", 1)[-1]

    def tactic(iri: str) -> str:
        seen, todo = set(), [iri]
        while todo:  # telusuri induk sampai ketemu d3f:enables (taktik)
            cur = todo.pop(0)
            if cur in seen:
                continue
            seen.add(cur)
            node = by_id.get(cur, {})
            enabled = _ids(node.get("d3f:enables"))
            if enabled:
                return label(enabled[0])
            todo += _ids(node.get("rdfs:subClassOf"))
        return ""

    techniques = []
    for n in graph:
        did = _text(n.get("d3f:d3fend-id"))
        if not did.startswith("D3-"):
            continue
        parents = [p for p in _ids(n.get("rdfs:subClassOf")) if "d3f:d3fend-id" in by_id.get(p, {})]
        relations = {}
        for key, value in n.items():
            if key.startswith("d3f:") and key not in NON_RELATION:
                targets = [label(i) for i in _ids(value)]
                if targets:
                    relations[key.split(":", 1)[1]] = sorted(set(targets))
        synonyms = n.get("d3f:synonym", [])
        techniques.append({
            "defend_id": did,
            "iri": n["@id"],
            "label": label(n["@id"]),
            "tactic": tactic(n["@id"]),
            "parents": [label(p) for p in parents],
            "definition": _text(n.get("d3f:definition")).strip(),
            "how_it_works": _how_it_works(_text(n.get("d3f:kb-article"))),
            "synonyms": [_text(x) for x in (synonyms if isinstance(synonyms, list) else [synonyms])],
            "relations": relations,
        })
    techniques.sort(key=lambda t: t["defend_id"])
    out_path = out_dir / "d3fend_techniques.json"
    out_path.write_text(json.dumps({"version": version, "source": D3FEND_ONTOLOGY,
                                    "techniques": techniques}, ensure_ascii=False, indent=2))
    no_tactic = sum(not t["tactic"] for t in techniques)
    print(f"[d3fend] ontologi {version}: {len(techniques)} teknik pertahanan D3-* "
          f"({no_tactic} tanpa taktik) -> {out_path.name}")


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
    crawl_ontology(out_dir, session)


def main():
    ap = argparse.ArgumentParser(description="Crawl mapping ATT&CK ke D3FEND")
    ap.add_argument("--out", default="data/d3fend", help="Direktori output")
    ap.add_argument("--attack", default=None,
                    help="techniques.json hasil crawlers/attack.py "
                         "(default: <out>/../attack/techniques.json)")
    ap.add_argument("--only-ontology", action="store_true",
                    help="Hanya unduh ontologi (d3fend_techniques.json), tanpa mapping per technique")
    args = ap.parse_args()
    if args.only_ontology:
        crawl_ontology(Path(args.out))
    else:
        crawl(Path(args.out), Path(args.attack) if args.attack else None)


if __name__ == "__main__":
    main()
