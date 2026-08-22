# cti-knowledge-crawler

Kumpulan crawler untuk mengumpulkan korpus **Cyber Security Knowledge**
(CVE, CVSS, CWE, CAPEC, MITRE ATT&CK) dari sumber resmi terbuka.

Teknik pengumpulan data mengikuti pendekatan yang dipakai Kurniawan et al.
(2021, ATT&CK-KG) dan Ghidini et al. (2019, SEPSES Knowledge Graph), yaitu
**hanya cara mengumpulkan datanya**, tanpa mengadopsi struktur knowledge
graph (RDF/SPARQL) yang dibangun kedua penelitian tersebut. Korpus hasil
crawler ini dipakai sebagai referensi kontekstual untuk memperkaya analisis
LLM, bukan basis data graph yang di-query terpisah.

## Sumber yang dicakup

| Sumber | Pengelola | Format | Prioritas | Status |
|---|---|---|---|---|
| CVE + CVSS | MITRE / NIST (NVD) | JSON (API 2.0) | Tinggi | `crawlers/nvd_cve.py` |
| MITRE ATT&CK (Enterprise) | MITRE | STIX 2.1 → JSON | Tinggi | `crawlers/attack.py` |
| CWE | MITRE | XML | Tinggi | `crawlers/cwe.py` |
| CAPEC | MITRE | XML | Tinggi | `crawlers/capec.py` |
| CISA KEV (Known Exploited Vulnerabilities) | CISA | JSON | Tinggi | `crawlers/cisa_kev.py` |
| CPE | NIST | XML/JSON | Sedang | belum diotomasi |
| Sigma Rules | SigmaHQ | YAML (git) | Sedang | belum diotomasi: `git clone https://github.com/SigmaHQ/sigma.git` |
| Snort Rules | Cisco/Snort | `.rules` | Sedang | belum diotomasi: `wget https://www.snort.org/downloads/community/community-rules.tar.gz` |

CVSS tidak punya crawler terpisah, datanya sudah termasuk dalam response
NVD (`metrics.cvssMetricV31`/`V30`/`V2`).

CISA KEV melengkapi CVE/CVSS dengan sinyal yang berbeda: bukan skor
statis, tapi daftar CVE yang **terbukti dieksploitasi aktif** di
lapangan. Data ini karya pemerintah AS (public domain domestik).

## Menjalankan

```bash
pip install -r requirements.txt
cp .env.example .env      # opsional, isi NVD_API_KEY kalau ada

python run_all.py --out data                    # crawl seluruh database
python run_all.py --out data --last-mod-days 30  # hanya CVE 30 hari terakhir

# atau jalankan satu per satu:
python -m crawlers.nvd_cve --out data/nvd --last-mod-days 30
python -m crawlers.attack --out data/attack
python -m crawlers.cwe --out data/cwe
python -m crawlers.capec --out data/capec
python -m crawlers.cisa_kev --out data/cisa_kev
```

Output masing-masing crawler adalah JSON yang sudah disederhanakan (ID,
nama, deskripsi, dan field relevan lain), siap dipakai sebagai konteks
tambahan untuk LLM tanpa perlu parsing XML/STIX lagi di downstream.

## Catatan

- NVD API: tanpa `NVD_API_KEY`, rate limit 5 request/30 detik (lambat untuk
  crawl penuh seluruh database CVE). Dengan key, 50 request/30 detik.
- ATT&CK diperbarui berkala (sekitar 2x/tahun), jalankan ulang
  `crawlers/attack.py` untuk update ke versi terbaru.
- CWE dan CAPEC diperbarui sekitar 1x/tahun.
- CISA KEV diperbarui harian oleh CISA (per Agustus 2026 berisi 1674
  entri), jalankan ulang `crawlers/cisa_kev.py` untuk data terbaru.
- Direktori `data/` (hasil crawl) sengaja tidak di-commit (lihat
  `.gitignore`), jalankan crawler sendiri untuk memperoleh datanya.

## Referensi

- Kurniawan, K., Ekelhart, A., & Kiesling, E. (2021). *An ATT&CK-KG for
  Linking Cybersecurity Attacks to Adversary Tactics and Techniques.*
  [ceur-ws.org/Vol-2980/paper363.pdf](https://ceur-ws.org/Vol-2980/paper363.pdf)
- Ghidini, E. et al. (2019). *The SEPSES Knowledge Graph: An Integrated
  Resource for Cybersecurity.* DOI:
  [10.1007/978-3-030-30796-7_13](https://link.springer.com/10.1007/978-3-030-30796-7_13)
