"""
vulnrichment.py: Crawler CISA Vulnrichment, pengayaan CVE dengan skor SSVC
(Stakeholder-Specific Vulnerability Categorization) dan cross-reference ke
CISA KEV, dianalisis manual oleh analis CISA. Lisensi CC0-1.0
(github.com/cisagov/vulnrichment).

Repo-nya besar (~300 MB, satu file JSON per CVE per tahun) dan tidak
tersedia sebagai satu feed gabungan, jadi crawler ini mengunduh snapshot
tarball repo (bukan `git clone`, jauh lebih ringan dan tidak butuh
binary git) lalu memfilter hanya CVE yang benar-benar sudah diperkaya
CISA (container ADP berjudul "CISA ADP Vulnrichment").

Pemakaian:
    python vulnrichment.py --out data/vulnrichment
    python vulnrichment.py --out data/vulnrichment --keep-extract  # simpan hasil ekstrak mentah
"""
import argparse
import json
import shutil
import tarfile
import tempfile
from pathlib import Path

import requests

TARBALL_URL = "https://codeload.github.com/cisagov/vulnrichment/tar.gz/refs/heads/develop"
ADP_TITLE = "CISA ADP Vulnrichment"


def extract_entry(cve_json: dict) -> dict | None:
    meta = cve_json.get("cveMetadata", {})
    adp_list = cve_json.get("containers", {}).get("adp", [])
    cisa_adp = next((a for a in adp_list if a.get("title") == ADP_TITLE), None)
    if cisa_adp is None:
        return None

    ssvc, kev = None, None
    for metric in cisa_adp.get("metrics", []):
        other = metric.get("other", {})
        if other.get("type") == "ssvc":
            ssvc = other.get("content", {}).get("options")
        elif other.get("type") == "kev":
            kev = other.get("content")

    affected = cisa_adp.get("affected", [])
    vendors = sorted({a.get("vendor", "") for a in affected if a.get("vendor")})
    products = sorted({a.get("product", "") for a in affected if a.get("product")})

    return {
        "cve_id": meta.get("cveId", ""),
        "date_published": meta.get("datePublished", ""),
        "ssvc_options": ssvc,
        "kev": kev,
        "vendors": vendors,
        "products": products,
    }


def _download_tarball(dest: Path) -> None:
    with requests.get(TARBALL_URL, stream=True, timeout=600) as resp:
        resp.raise_for_status()
        with open(dest, "wb") as f:
            for chunk in resp.iter_content(chunk_size=1 << 20):
                f.write(chunk)


def crawl(out_dir: Path, keep_extract: bool = False) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    work_dir = Path(tempfile.mkdtemp(prefix="vulnrichment_"))
    tarball_path = work_dir / "vulnrichment.tar.gz"

    print(f"[vulnrichment] mengunduh {TARBALL_URL} (bisa beberapa menit, ~300 MB)")
    _download_tarball(tarball_path)

    print("[vulnrichment] mengekstrak tarball...")
    extract_dir = work_dir / "extracted"
    extract_dir.mkdir()
    with tarfile.open(tarball_path) as tf:
        tf.extractall(extract_dir, filter="data")
    tarball_path.unlink()

    repo_root = next(extract_dir.iterdir())  # subfolder tunggal: vulnrichment-<branch>
    json_files = list(repo_root.glob("[12][0-9][0-9][0-9]/**/*.json"))
    print(f"[vulnrichment] {len(json_files)} file CVE ditemukan, memfilter yang "
          f"sudah diperkaya CISA (SSVC/KEV)...")

    entries = []
    skipped = 0
    for path in json_files:
        try:
            data = json.loads(path.read_text())
        except (json.JSONDecodeError, UnicodeDecodeError):
            skipped += 1
            continue
        entry = extract_entry(data)
        if entry is not None:
            entries.append(entry)

    entries.sort(key=lambda e: e["cve_id"])
    kev_count = sum(1 for e in entries if e["kev"])

    out_path = out_dir / "enriched_cves.json"
    out_path.write_text(json.dumps(entries, ensure_ascii=False, indent=2))
    print(f"[vulnrichment] {len(entries)} CVE dengan pengayaan CISA "
          f"({kev_count} di antaranya juga tercatat di KEV, {skipped} file gagal parse) "
          f"-> {out_path.name}")

    if keep_extract:
        dest = out_dir / "repo_extract"
        if dest.exists():
            shutil.rmtree(dest)
        shutil.move(str(repo_root), str(dest))
        print(f"[vulnrichment] hasil ekstrak mentah disimpan -> {dest}")

    shutil.rmtree(work_dir, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser(description="Crawl CISA Vulnrichment")
    ap.add_argument("--out", default="data/vulnrichment", help="Direktori output")
    ap.add_argument("--keep-extract", action="store_true",
                     help="Simpan hasil ekstrak tarball mentah (default: dihapus setelah selesai)")
    args = ap.parse_args()
    crawl(Path(args.out), keep_extract=args.keep_extract)


if __name__ == "__main__":
    main()
