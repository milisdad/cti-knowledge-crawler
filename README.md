# cti-knowledge-crawler

Kumpulan crawler untuk mengumpulkan korpus **Cyber Security Knowledge**
(CVE, CVSS, CWE, CAPEC, MITRE ATT&CK, CISA KEV, EPSS, D3FEND, Atomic Red
Team, CISA Vulnrichment, Exploit-DB) dari sumber resmi terbuka.

Teknik pengumpulan data mengikuti pendekatan yang dipakai Kurniawan et al.
(2021, ATT&CK-KG) dan Ghidini et al. (2019, SEPSES Knowledge Graph), yaitu
**hanya cara mengumpulkan datanya**, tanpa mengadopsi struktur knowledge
graph (RDF/SPARQL) yang dibangun kedua penelitian tersebut. Korpus hasil
crawler ini dipakai sebagai referensi kontekstual untuk memperkaya analisis
LLM, bukan basis data graph yang di-query terpisah.

## Sumber yang dicakup

| Sumber | Pengelola | Format | Lisensi data | Status |
|---|---|---|---|---|
| CVE + CVSS | MITRE / NIST (NVD) | JSON (API 2.0) | Karya pemerintah AS | `crawlers/nvd_cve.py` |
| MITRE ATT&CK (Enterprise) | MITRE | STIX 2.1 → JSON | Terms of use MITRE | `crawlers/attack.py` |
| CWE | MITRE | XML | Terms of use MITRE | `crawlers/cwe.py` |
| CAPEC | MITRE | XML | Terms of use MITRE | `crawlers/capec.py` |
| CISA KEV (Known Exploited Vulnerabilities) | CISA | JSON | Karya pemerintah AS | `crawlers/cisa_kev.py` |
| EPSS (Exploit Prediction Scoring System) | FIRST.org | CSV (bulk) | Akses terbuka (tanpa nama lisensi OSS formal) | `crawlers/epss.py` |
| D3FEND (mapping ke ATT&CK + ontologi teknik) | MITRE | JSON (API per technique ATT&CK, ontologi JSON-LD) | Kontrak pemerintah AS, kode open source | `crawlers/d3fend.py` (butuh `data/attack` lebih dulu) |
| Atomic Red Team | Red Canary | YAML | MIT License | `crawlers/atomic_red_team.py` |
| CISA Vulnrichment (SSVC + KEV per-CVE) | CISA | JSON (git) | CC0-1.0 | `crawlers/vulnrichment.py` |
| Exploit-DB (metadata exploit publik) | OffSec | CSV (repo GitLab resmi) | GPL-2.0 (repo exploitdb) | `crawlers/exploitdb.py` |
| CPE | NIST | XML/JSON | Karya pemerintah AS | belum diotomasi |
| Sigma Rules | SigmaHQ | YAML (git) | DRL 1.1 | belum diotomasi: `git clone https://github.com/SigmaHQ/sigma.git` |
| Snort Rules | Cisco/Snort | `.rules` | GPLv2 (community rules) | belum diotomasi: `wget https://www.snort.org/downloads/community/community-rules.tar.gz` |

CVSS tidak punya crawler terpisah, datanya sudah termasuk dalam response
NVD (`metrics.cvssMetricV31`/`V30`/`V2`).

Lima sumber di atas melengkapi CVE/CVSS/CWE/CAPEC/ATT&CK dengan sinyal
yang tidak ditawarkan skor statis:

- **CISA KEV**: CVE yang **terbukti dieksploitasi aktif** di lapangan (biner).
- **EPSS**: probabilitas (0-1) sebuah CVE dieksploitasi dalam 30 hari ke depan.
- **D3FEND**: teknik defensif (countermeasure) yang memetakan langsung ke
  technique ID ATT&CK, pelengkap sisi ofensif `crawlers/attack.py`.
- **Atomic Red Team**: skrip simulasi serangan nyata per technique ATT&CK,
  untuk menghasilkan skenario uji (relevan dengan kebutuhan "pengujian
  skenario MITRE ATT&CK").
- **CISA Vulnrichment**: skor SSVC (urgensi penanganan) per CVE yang sudah
  dianalisis manual oleh CISA, plus cross-reference ke KEV.
- **Exploit-DB**: CVE yang sudah punya **exploit publik** (kode PoC/exploit
  tersedia bebas), lengkap dengan status terverifikasi dan modul Metasploit.
  Melengkapi KEV (terbukti dieksploitasi), EPSS (peluang), dan CVSS
  (keparahan) untuk prioritas penanganan.

## Menjalankan

```bash
pip install -r requirements.txt
# NVD API key (opsional): isi konstanta NVD_API_KEY di crawlers/nvd_cve.py,
# atau cp .env.example .env lalu isi NVD_API_KEY di sana

python run_all.py --out data                       # crawl semua sumber
python run_all.py --out data --last-mod-days 30     # hanya CVE 30 hari terakhir
python run_all.py --out data --skip-vulnrichment    # lewati clone ~300 MB

# atau jalankan satu per satu:
python -m crawlers.nvd_cve --out data/nvd --last-mod-days 30
python -m crawlers.attack --out data/attack
python -m crawlers.cwe --out data/cwe
python -m crawlers.capec --out data/capec
python -m crawlers.cisa_kev --out data/cisa_kev
python -m crawlers.epss --out data/epss
python -m crawlers.d3fend --out data/d3fend
python -m crawlers.atomic_red_team --out data/atomic_red_team
python -m crawlers.vulnrichment --out data/vulnrichment
python -m crawlers.exploitdb --out data/exploitdb          # CSV saja
python -m crawlers.exploitdb --out data/exploitdb --git    # clone awal, lalu sinkron
```

Output masing-masing crawler adalah JSON yang sudah disederhanakan (ID,
nama, deskripsi, dan field relevan lain), siap dipakai sebagai konteks
tambahan untuk LLM tanpa perlu parsing XML/STIX lagi di downstream.

## Catatan

- NVD API: tanpa `NVD_API_KEY`, rate limit 5 request/30 detik (lambat untuk
  crawl penuh seluruh database CVE). Dengan key, 50 request/30 detik.
  Key diisi di konstanta `NVD_API_KEY` di `crawlers/nvd_cve.py`; bila
  kosong, dipakai variabel lingkungan `NVD_API_KEY`, lalu berkas `.env`.
  Repo ini publik, jadi jangan commit berkas itu dengan key terisi
  (`.env` sudah masuk `.gitignore`). Key dikirim lewat header `apiKey`,
  dan tidak pernah dicetak ke log. Rentang `--last-mod-days` lebih dari
  120 hari dipecah otomatis karena NVD membatasi rentang tanggal maksimal
  120 hari. Respons 403/429/5xx dicoba ulang dengan jeda bertahap.
- This product uses data from the NVD API but is not endorsed or certified
  by the NVD.
- ATT&CK diperbarui berkala (sekitar 2x/tahun), jalankan ulang
  `crawlers/attack.py` untuk update ke versi terbaru.
- CWE dan CAPEC diperbarui sekitar 1x/tahun.
- CISA KEV diperbarui harian oleh CISA (per Agustus 2026 berisi 1674
  entri), jalankan ulang `crawlers/cisa_kev.py` untuk data terbaru.
- EPSS diperbarui harian oleh FIRST.org (per Agustus 2026 mencakup lebih
  dari 360.000 CVE).
- D3FEND: crawler menghasilkan dua berkas. `attack_to_defend.json` berisi
  mapping ATT&CK ke D3FEND dari API per technique (CSV inferensi lama sudah
  HTTP 404). `d3fend_techniques.json` berisi ringkasan ontologi JSON-LD
  (`d3fend.json`): setiap teknik D3-* dengan definisi, bagian "How it works",
  sinonim, induk, taktik, dan artefak. Teknik analitik matematis (D3A-*)
  dilewati. Bukan untuk query SPARQL/reasoning penuh.
- Atomic Red Team: dependency `pyyaml` diperlukan (lihat
  `requirements.txt`). File `atomics/Indexes/index.yaml` yang diunduh
  berukuran sekitar 6.5 MB.
- CISA Vulnrichment: mengunduh snapshot tarball repo (sekitar 300 MB,
  bukan `git clone`, tidak butuh binary git), lalu memfilter CVE yang
  punya container "CISA ADP Vulnrichment" (repo ini memang berisi
  himpunan CVE yang sudah dipilih CISA untuk diperkaya, bukan mirror
  seluruh basis data CVE). Hasil ekstrak sementara dihapus otomatis
  setelah crawl selesai, kecuali dipanggil dengan `--keep-extract`.
  Butuh koneksi yang stabil untuk durasi unduhan; di jaringan lambat
  proses ini bisa memakan beberapa menit.
- Exploit-DB: crawler membaca indeks CSV resmi OffSec di
  `gitlab.com/exploit-database/exploitdb` (sekitar 10 MB), bukan scraping
  www.exploit-db.com. Hanya metadata yang diambil; kode exploit sengaja
  tidak diunduh. Keluaran: `exploits.json` (satu entri per EDB-ID),
  `cve_to_exploits.json` (per CVE: jumlah exploit, yang terverifikasi,
  modul Metasploit, tanggal exploit publik pertama/terakhir, tipe,
  platform), dan `metadata.json` (sumber, ref, waktu unduh). CSV menulis
  satu baris per tag untuk exploit bertag ganda; crawler menggabungkannya
  (per Desember 2026: 47.182 baris = 46.710 exploit, 28.164 CVE unik).
  `--ref <tag>` mengunci snapshot harian (mis. `2026-12-14`) agar analisis
  bisa diulang; `--shellcodes` menambah `shellcodes.json`.
  `--git`: clone awal repo resmi ke `data/exploitdb/repo` (partial clone,
  sekitar 400 MB termasuk seluruh kode exploit, sekitar 30 detik), lalu
  setiap jalan berikutnya `git fetch` dari repo utama (beberapa detik).
  Mode ini menulis `changes.json`: EDB-ID yang ditambah, dihapus, dan yang
  metadatanya berubah per kolom sejak sinkronisasi sebelumnya; riwayat
  koreksi lengkap tersedia lewat `git log -p files_exploits.csv`. Folder
  `repo/` berisi kode exploit: jangan di-commit atau dibagikan.
  Repo paket Kali (`gitlab.com/kalilinux/packages/exploitdb`) tidak
  dipakai: isinya snapshot berkala dari repo resmi (dicek 2026-12-15:
  versi 20261204, identik dengan tag resmi `2026-12-04`) ditambah
  pengemasan Debian dan satu patch lokasi CSV untuk `searchsploit`. Setelah
  snapshot itu OffSec mengoreksi 5.380 deskripsi dan 645 kolom kode CVE,
  sehingga repo resmi memuat 232 CVE lebih banyak.
- Direktori `data/` (hasil crawl) sengaja tidak di-commit (lihat
  `.gitignore`), jalankan crawler sendiri untuk memperoleh datanya.

## Referensi

- Kurniawan, K., Ekelhart, A., & Kiesling, E. (2021). *An ATT&CK-KG for
  Linking Cybersecurity Attacks to Adversary Tactics and Techniques.*
  [ceur-ws.org/Vol-2980/paper363.pdf](https://ceur-ws.org/Vol-2980/paper363.pdf)
- Ghidini, E. et al. (2019). *The SEPSES Knowledge Graph: An Integrated
  Resource for Cybersecurity.* DOI:
  [10.1007/978-3-030-30796-7_13](https://link.springer.com/10.1007/978-3-030-30796-7_13)
- CISA. *Known Exploited Vulnerabilities Catalog.*
  [cisa.gov/known-exploited-vulnerabilities-catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- FIRST.org. *Exploit Prediction Scoring System (EPSS).*
  [first.org/epss](https://www.first.org/epss/)
- MITRE. *D3FEND Knowledge Graph.*
  [d3fend.mitre.org](https://d3fend.mitre.org/)
- Red Canary. *Atomic Red Team.*
  [github.com/redcanaryco/atomic-red-team](https://github.com/redcanaryco/atomic-red-team)
- CISA. *Vulnrichment.*
  [github.com/cisagov/vulnrichment](https://github.com/cisagov/vulnrichment)
- OffSec. *Exploit Database.*
  [gitlab.com/exploit-database/exploitdb](https://gitlab.com/exploit-database/exploitdb)
