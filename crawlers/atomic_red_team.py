"""
atomic_red_team.py: Crawler Atomic Red Team, skrip simulasi serangan yang
dipetakan langsung ke technique ID MITRE ATT&CK.

Relevan untuk kebutuhan "pengujian skenario MITRE ATT&CK" (disebut di
proposal SOC-01): dipakai untuk menghasilkan skenario uji nyata guna
memvalidasi kemampuan deteksi/analisis sistem. Lisensi MIT
(github.com/redcanaryco/atomic-red-team).

Pemakaian:
    python atomic_red_team.py --out data/atomic_red_team

Catatan: mengunduh atomics/Indexes/index.yaml (~6.5 MB), gabungan semua
platform. Butuh dependency `pyyaml` (lihat requirements.txt).
"""
import argparse
import json
from pathlib import Path

import requests
import yaml

INDEX_URL = (
    "https://raw.githubusercontent.com/redcanaryco/atomic-red-team/"
    "master/atomics/Indexes/index.yaml"
)


def simplify_test(test: dict) -> dict:
    executor = test.get("executor", {}) or {}
    return {
        "name": test.get("name", ""),
        "description": (test.get("description") or "").strip(),
        "supported_platforms": test.get("supported_platforms", []),
        "executor_name": executor.get("name", ""),
        "command": executor.get("command", ""),
        "cleanup_command": executor.get("cleanup_command", ""),
        "elevation_required": bool(executor.get("elevation_required", False)),
    }


def crawl(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)

    print(f"[atomic_red_team] mengunduh {INDEX_URL}")
    resp = requests.get(INDEX_URL, timeout=120)
    resp.raise_for_status()

    index = yaml.safe_load(resp.text)

    # index.yaml dikelompokkan per tactic lalu per technique ID; technique
    # yang sama bisa muncul di lebih dari satu tactic (deduplikasi di sini).
    by_technique = {}
    tactics_of = {}

    for tactic, techniques in index.items():
        if not isinstance(techniques, dict):
            continue
        for tid, payload in techniques.items():
            tactics_of.setdefault(tid, set()).add(tactic)
            if tid in by_technique:
                continue
            tests = [simplify_test(t) for t in (payload.get("atomic_tests") or [])]
            by_technique[tid] = tests

    techniques_out = []
    for tid in sorted(by_technique):
        techniques_out.append({
            "technique_id": tid,
            "tactics": sorted(tactics_of.get(tid, [])),
            "test_count": len(by_technique[tid]),
            "tests": by_technique[tid],
        })

    out_path = out_dir / "atomic_tests.json"
    out_path.write_text(json.dumps(techniques_out, ensure_ascii=False, indent=2))
    total_tests = sum(t["test_count"] for t in techniques_out)
    print(f"[atomic_red_team] {len(techniques_out)} technique, "
          f"{total_tests} atomic test -> {out_path.name}")


def main():
    ap = argparse.ArgumentParser(description="Crawl Atomic Red Team index")
    ap.add_argument("--out", default="data/atomic_red_team", help="Direktori output")
    args = ap.parse_args()
    crawl(Path(args.out))


if __name__ == "__main__":
    main()
