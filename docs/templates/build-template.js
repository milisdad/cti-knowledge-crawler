const fs = require("fs");
const D = require("docx");
const {
  Document, Packer, Paragraph, TextRun, Table, TableRow, TableCell, Header, Footer, AlignmentType,
  LevelFormat, HeadingLevel, BorderStyle, WidthType, ShadingType, PageNumber, PageBreak,
  TableOfContents, VerticalAlign,
} = D;

const W = 9638; // lebar konten A4, margin 2 cm
const FONT = "Arial";
const NAVY = "1F3864", RED = "C00000", GREY = "595959", LIGHT = "EAEFF7";
const SEV = { Kritis: "C00000", Tinggi: "E36C0A", Sedang: "BF9000", Rendah: "548235", Informasional: "2E75B6" };

const run = (t, o = {}) => new TextRun({ text: t, font: FONT, size: 22, ...o });
const P = (t, o = {}) =>
  new Paragraph({ spacing: { after: 120, line: 276 }, alignment: o.align, children: Array.isArray(t) ? t : [run(t, o.run || {})], ...(o.p || {}) });
const guide = (t) => P(t, { run: { italics: true, color: GREY, size: 20 } });
const field = (t) => run(t, { color: RED });
const H1 = (t) => new Paragraph({ heading: HeadingLevel.HEADING_1, children: [new TextRun({ text: t, font: FONT })] });
const H2 = (t) => new Paragraph({ heading: HeadingLevel.HEADING_2, children: [new TextRun({ text: t, font: FONT })] });
const H3 = (t) => new Paragraph({ heading: HeadingLevel.HEADING_3, children: [new TextRun({ text: t, font: FONT })] });
const bullet = (t) =>
  new Paragraph({ numbering: { reference: "bul", level: 0 }, spacing: { after: 60, line: 276 }, children: Array.isArray(t) ? t : [run(t)] });
const num = (ref, t) =>
  new Paragraph({ numbering: { reference: ref, level: 0 }, spacing: { after: 80, line: 276 }, children: Array.isArray(t) ? t : [run(t)] });
const brk = () => new Paragraph({ children: [new PageBreak()] });

const line = { style: BorderStyle.SINGLE, size: 4, color: "999999" };
const borders = { top: line, bottom: line, left: line, right: line };
const cell = (content, w, o = {}) =>
  new TableCell({
    width: { size: w, type: WidthType.DXA },
    borders,
    verticalAlign: VerticalAlign.CENTER,
    margins: { top: 70, bottom: 70, left: 110, right: 110 },
    shading: o.fill ? { fill: o.fill, type: ShadingType.CLEAR, color: "auto" } : undefined,
    columnSpan: o.span,
    children: (Array.isArray(content) ? content : [content]).map((c) =>
      typeof c === "string"
        ? new Paragraph({ alignment: o.align, spacing: { after: 0 }, children: [run(c, { size: 20, bold: o.bold, color: o.color })] })
        : c
    ),
  });
function table(headers, rows, widths) {
  const hdr = new TableRow({
    tableHeader: true,
    children: headers.map((h, i) => cell(h, widths[i], { fill: NAVY, bold: true, color: "FFFFFF" })),
  });
  const body = rows.map((r) => new TableRow({ children: r.map((c, i) => cell(c, widths[i])) }));
  return new Table({ width: { size: W, type: WidthType.DXA }, columnWidths: widths, rows: [hdr, ...body] });
}
function kv(rows, w1 = 2600) {
  return new Table({
    width: { size: W, type: WidthType.DXA },
    columnWidths: [w1, W - w1],
    rows: rows.map(
      ([k, v]) => new TableRow({ children: [cell(k, w1, { fill: LIGHT, bold: true }), cell(v, W - w1)] })
    ),
  });
}
const gap = () => new Paragraph({ spacing: { after: 120 }, children: [] });

// ---------- sampul / memo ----------
const memoCol = [1700, 300, W - 2000];
const memoRow = (k, v) =>
  new TableRow({
    children: [cell(k, memoCol[0]), cell(":", memoCol[1], { align: AlignmentType.CENTER }), cell(v, memoCol[2])],
  });
const cover = [
  new Paragraph({
    spacing: { after: 200 },
    children: [run("R A H A S I A", { bold: true, color: RED, size: 28 }), run("      TLP:[AMBER+STRICT / AMBER / GREEN / CLEAR]", { bold: true, size: 20, color: GREY })],
  }),
  new Table({
    width: { size: W, type: WidthType.DXA },
    columnWidths: memoCol,
    rows: [
      memoRow("KEPADA", "[JABATAN PIMPINAN PENERIMA LAPORAN]\nCQ. [UNIT TERKAIT 1]\n[UNIT TERKAIT 2]".split("\n").map((t) => new Paragraph({ spacing: { after: 0 }, children: [run(t, { size: 20 })] }))),
      memoRow("DARI", "[UNIT PELAKSANA, mis. BIDANG PERSANDIAN DAN KEAMANAN INFORMASI]"),
      memoRow("PERIHAL", "LAPORAN [PENGUJIAN KEAMANAN / CYBER THREAT INTELLIGENCE] [NAMA SISTEM / URL / TOPIK]"),
      memoRow("NOMOR", "[No. urut]/[PENTEST|CTI]/[BULAN ROMAWI]/[TAHUN]"),
      memoRow("TANGGAL", "[TANGGAL BULAN TAHUN]"),
      memoRow("VERSI", "[1.0 / DRAF]"),
    ],
  }),
  new Paragraph({ spacing: { before: 1800 }, children: [] }),
  new Table({
    width: { size: W, type: WidthType.DXA },
    columnWidths: [W / 2, W / 2].map(Math.floor),
    borders: { top: { style: BorderStyle.NONE }, bottom: { style: BorderStyle.NONE }, left: { style: BorderStyle.NONE }, right: { style: BorderStyle.NONE }, insideHorizontal: { style: BorderStyle.NONE }, insideVertical: { style: BorderStyle.NONE } },
    rows: [
      new TableRow({
        children: ["MENGETAHUI,\n[JABATAN PEJABAT PENGESAH / KEPALA BIDANG]\n\n\n\n[NAMA LENGKAP, GELAR]\nNIP: [NIP]", "[KOTA], [TANGGAL]\nPENGUJI / ANALIS\n[JABATAN PENGUJI]\n\n\n[NAMA LENGKAP, GELAR]\nNIP/ID: [NIP/ID]"].map((txt) =>
          new TableCell({
            width: { size: Math.floor(W / 2), type: WidthType.DXA },
            borders: { top: { style: BorderStyle.NONE }, bottom: { style: BorderStyle.NONE }, left: { style: BorderStyle.NONE }, right: { style: BorderStyle.NONE } },
            children: txt.split("\n").map((t) => new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 0 }, children: [run(t, { size: 20 })] })),
          })
        ),
      }),
    ],
  }),
  brk(),
];

// ---------- kendali dokumen + daftar isi ----------
const front = [
  new Paragraph({ children: [run("Kendali Dokumen", { bold: true, size: 28, color: NAVY })], spacing: { after: 160 } }),
  kv([
    ["Judul", "[Judul laporan]"],
    ["Nomor dokumen", "[No. dokumen]"],
    ["Klasifikasi", "RAHASIA / TLP:[...]  (lihat Lampiran C untuk arti label)"],
    ["Pemilik dokumen", "[Unit / nama]"],
    ["Periode kegiatan", "[tanggal mulai] s.d. [tanggal selesai]"],
    ["Distribusi", "[Daftar penerima; dilarang diteruskan di luar daftar ini]"],
  ]),
  gap(),
  new Paragraph({ children: [run("Riwayat Revisi", { bold: true, size: 24, color: NAVY })], spacing: { after: 100 } }),
  table(["Versi", "Tanggal", "Penyusun", "Perubahan"], [["0.1", "[tgl]", "[nama]", "Draf awal"], ["1.0", "[tgl]", "[nama]", "Rilis"]], [900, 1800, 2400, W - 5100]),
  gap(),
  new Paragraph({ children: [run("Daftar Isi", { bold: true, size: 28, color: NAVY })], spacing: { before: 240, after: 120 } }),
  new TableOfContents("Daftar Isi", { hyperlink: true, headingStyleRange: "1-3" }),
  guide("Catatan: setelah dokumen dibuka di Word, klik kanan daftar isi lalu pilih Update Field > Update entire table."),
  brk(),
];

// ---------- 1-4 ----------
const sec1 = [
  H1("1. Deskripsi Pekerjaan"),
  H2("1.1 Latar Belakang"),
  guide("Jelaskan mengapa kegiatan dilakukan: permintaan pemilik sistem, kewajiban kepatuhan, insiden, atau program keamanan berkala."),
  P([field("[Uraian latar belakang.]")]),
  H2("1.2 Tujuan"),
  bullet([field("[Mengidentifikasi apakah penyerang dari luar/dalam dapat menembus pertahanan sistem.]")]),
  bullet([field("[Menilai dampak terhadap kerahasiaan, integritas, dan ketersediaan (CIA).]")]),
  bullet([field("[Menyusun rekomendasi perbaikan yang dapat ditindaklanjuti dan diprioritaskan.]")]),
  H2("1.3 Dasar dan Otorisasi"),
  guide("Pengujian tanpa izin tertulis tidak boleh dilakukan. Cantumkan surat tugas/permintaan dan pihak yang memberi izin."),
  kv([
    ["Surat tugas / permintaan", "[nomor, tanggal]"],
    ["Pemberi izin (pemilik sistem)", "[nama, jabatan]"],
    ["Dasar peraturan / standar", "[mis. UU PDP, SPBE, ISO/IEC 27001, NIST SP 800-115]"],
    ["Jadwal pelaksanaan", "[tanggal, jam, jendela pengujian yang disepakati]"],
    ["Kontak darurat", "[nama, telepon] bila terjadi gangguan layanan"],
  ]),
  gap(),
  H2("1.4 Tim Pelaksana"),
  table(["Nama", "Peran", "Tanggung jawab"], [["[nama]", "Ketua / penguji utama", "[...]"], ["[nama]", "Analis CTI", "[...]"], ["[nama]", "Reviewer", "[...]"]], [2800, 2600, W - 5400]),
  gap(),
  brk(),
];

const sec2 = [
  H1("2. Ruang Lingkup"),
  H2("2.1 Dalam Lingkup"),
  table(
    ["No", "Aset", "Alamat / URL / IP", "Jenis", "Pemilik"],
    [["1", "[nama sistem]", "[https://... / 10.x.x.x]", "[Web / Jaringan / Host / API]", "[unit]"], ["2", "[...]", "[...]", "[...]", "[...]"]],
    [600, 2200, 2800, 2200, W - 7800]
  ),
  gap(),
  H2("2.2 Di Luar Lingkup"),
  bullet([field("[Serangan penolakan layanan (DoS/DDoS)]")]),
  bullet([field("[Rekayasa sosial terhadap pegawai]")]),
  bullet([field("[Sistem pihak ketiga / penyedia awan tanpa izin tertulis]")]),
  H2("2.3 Pendekatan dan Aturan Keterlibatan"),
  kv([
    ["Sudut pandang", "[Black box / Grey box / White box]"],
    ["Posisi penguji", "[Eksternal (pengguna Internet) / Internal (pegawai) / Administrator]"],
    ["Jendela waktu", "[mis. di luar jam layanan puncak]"],
    ["Teknik terlarang", "[mis. eksploitasi destruktif, eksfiltrasi data nyata, pemutusan layanan]"],
    ["Penanganan data", "[Data sensitif yang ditemukan dimasking pada laporan dan dihapus setelah kegiatan]"],
  ]),
  gap(),
  H2("2.4 Batasan dan Asumsi"),
  P([field("[Mis. waktu terbatas, akun uji yang diberikan, bagian sistem yang tidak dapat diakses.]")]),
];

const sec3 = [
  H1("3. Metodologi"),
  H2("3.1 Kerangka Acuan"),
  P("Kegiatan mengacu pada kerangka yang diakui. Hapus yang tidak dipakai."),
  table(
    ["Kerangka", "Dipakai untuk"],
    [
      ["ISSAF (OISSG)", "Alur penilaian: perencanaan, penilaian (pengumpulan informasi sampai penghapusan jejak), pelaporan"],
      ["NIST SP 800-115", "Panduan teknis pengujian dan penilaian keamanan informasi"],
      ["OWASP WSTG / Top 10 / ASVS", "Pengujian aplikasi web dan API"],
      ["PTES / OSSTMM", "Standar pelaksanaan uji penetrasi dan metrik keamanan operasional"],
      ["MITRE ATT&CK, CAPEC, D3FEND", "Pemetaan taktik/teknik penyerang dan kontra-ukuran defensif"],
      ["CVSS v3.1 / v4.0, EPSS, CISA KEV", "Penilaian dan prioritisasi kerentanan"],
    ],
    [3000, W - 3000]
  ),
  gap(),
  H2("3.2 Tahapan Pelaksanaan"),
  table(
    ["Fase", "Kegiatan", "Keluaran"],
    [
      ["I. Perencanaan", "Penetapan lingkup, izin, aturan keterlibatan", "Surat izin, rencana uji"],
      ["II. Pengumpulan informasi", "Pasif (OSINT, DNS, WHOIS) dan aktif (pemindaian)", "Daftar aset dan layanan"],
      ["III. Pemetaan jaringan", "Pemindaian port, sidik jari OS/layanan, enumerasi", "Peta layanan dan versi"],
      ["IV. Identifikasi kerentanan", "Pemindai otomatis dan verifikasi manual; korelasi CVE/KEV/EPSS", "Daftar kandidat kerentanan"],
      ["V. Penetrasi dan eskalasi", "Eksploitasi terkendali, pembuktian dampak", "Bukti (PoC), jalur serangan"],
      ["VI. Pelaporan dan pembersihan", "Penyusunan laporan, presentasi, penghapusan artefak uji", "Laporan akhir, berita acara"],
    ],
    [2300, 4500, W - 6800]
  ),
  gap(),
  H2("3.3 Perangkat yang Digunakan"),
  table(
    ["Perangkat", "Versi", "Tujuan"],
    [["[nmap]", "[7.x]", "Pemetaan jaringan dan layanan"], ["[nikto / nuclei]", "[...]", "Identifikasi kerentanan web"], ["[sqlmap]", "[...]", "Pengujian SQL injection"], ["[Burp Suite / ZAP]", "[...]", "Pengujian aplikasi web"], ["[Korpus CTI (CVE, KEV, EPSS, ATT&CK, CWE, CAPEC, D3FEND)]", "[tgl indeks]", "Pengayaan dan prioritisasi temuan"]],
    [3400, 1500, W - 4900]
  ),
  gap(),
  H2("3.4 Penilaian Tingkat Risiko"),
  P("Tingkat keparahan ditetapkan dari skor CVSS dan dikoreksi oleh konteks: apakah kerentanan terbukti dieksploitasi (CISA KEV), peluang eksploitasinya (EPSS), ketersediaan eksploit/PoC, serta eksposur dan kekritisan aset. Prioritas perbaikan tidak hanya didasarkan pada CVSS."),
  new Table({
    width: { size: W, type: WidthType.DXA },
    columnWidths: [1800, 1800, W - 3600],
    rows: [
      new TableRow({ tableHeader: true, children: [cell("Severity", 1800, { fill: NAVY, bold: true, color: "FFFFFF" }), cell("Skor CVSS", 1800, { fill: NAVY, bold: true, color: "FFFFFF" }), cell("Arti dan target penanganan", W - 3600, { fill: NAVY, bold: true, color: "FFFFFF" })] }),
      ...[
        ["Kritis", "9.0 - 10.0", "Dapat diambil alih dari jarak jauh / dieksploitasi aktif. Tangani segera, target [1-3 hari]."],
        ["Tinggi", "7.0 - 8.9", "Dampak besar, eksploitasi mudah. Target [7-14 hari]."],
        ["Sedang", "4.0 - 6.9", "Butuh kondisi tertentu. Target [30 hari]."],
        ["Rendah", "0.1 - 3.9", "Dampak kecil. Target [90 hari] atau siklus berikutnya."],
        ["Informasional", "0.0", "Praktik terbaik / temuan tanpa dampak langsung."],
      ].map(([s, c, t]) => new TableRow({ children: [cell(s, 1800, { bold: true, color: SEV[s] }), cell(c, 1800), cell(t, W - 3600)] })),
    ],
  }),
  gap(),
  brk(),
];

const sec4 = [
  H1("4. Ringkasan Eksekutif dan Rekomendasi"),
  H2("4.1 Ringkasan Eksekutif"),
  guide("Untuk pimpinan non-teknis: maksimal satu halaman, tanpa jargon. Jawab: apa yang diuji, apa hasilnya, seberapa berbahaya, apa yang harus dilakukan."),
  P([field("[Kegiatan dilaksanakan atas permintaan ... untuk menilai ... Hasil utama: ... Dampak bagi organisasi: ... Tindakan prioritas: ...]")]),
  H2("4.2 Ringkasan Temuan"),
  new Table({
    width: { size: W, type: WidthType.DXA },
    columnWidths: [1928, 1928, 1928, 1927, 1927],
    rows: [
      new TableRow({ children: Object.keys(SEV).map((s) => cell(s, [1928, 1928, 1928, 1927, 1927][Object.keys(SEV).indexOf(s)], { fill: SEV[s], bold: true, color: "FFFFFF", align: AlignmentType.CENTER })) }),
      new TableRow({ children: Object.keys(SEV).map((s, i) => cell("[0]", [1928, 1928, 1928, 1927, 1927][i], { align: AlignmentType.CENTER, bold: true })) }),
    ],
  }),
  gap(),
  table(
    ["No", "Temuan", "Severity", "CVSS", "KEV / EPSS", "Status"],
    [["5.1", "[Judul temuan]", "[Kritis]", "[9.8]", "[Ya / 0.97]", "[Terbuka]"], ["5.2", "[Judul temuan]", "[Sedang]", "[6.4]", "[Tidak / 0.01]", "[Terbuka]"]],
    [700, 3500, 1300, 1000, 1700, W - 8200]
  ),
  gap(),
  H2("4.3 Rekomendasi"),
  guide("Urutkan menurut prioritas (KEV > EPSS > CVSS > konteks aset), bukan menurut nomor temuan. Kaitkan dengan acuan (NIST SP 800-40 patch management, SP 800-63B kata sandi, dll)."),
  num("rec", [run("Prioritas segera: ", { bold: true }), field("[mis. terapkan patch untuk kerentanan yang terbukti dieksploitasi (KEV) pada ... ]")]),
  num("rec", [run("Kata sandi dan akses: ", { bold: true }), field("[mis. kata sandi kuat, MFA pada antarmuka administrasi, tidak ada penggunaan ulang kredensial]")]),
  num("rec", [run("Segmentasi: ", { bold: true }), field("[mis. batas kepercayaan antar-segmen; akun administrasi terpisah]")]),
  num("rec", [run("Manajemen perubahan dan konfigurasi: ", { bold: true }), field("[mis. baseline hardening, tinjau konfigurasi bawaan]")]),
  num("rec", [run("Pemantauan dan deteksi: ", { bold: true }), field("[mis. aturan deteksi untuk teknik ATT&CK yang dipakai, log terpusat]")]),
  num("rec", [run("Penilaian berkala: ", { bold: true }), field("[mis. pemindaian kerentanan [bulanan], uji penetrasi [tahunan], uji ulang setelah perbaikan]")]),
  brk(),
];

// ---------- 5 temuan ----------
function finding(n, title) {
  return [
    H2(`5.${n} ${title}`),
    new Table({
      width: { size: W, type: WidthType.DXA },
      columnWidths: [2600, W - 2600],
      rows: [
        ["Severity", [run("[Kritis / Tinggi / Sedang / Rendah / Informasional]", { size: 20, bold: true, color: RED })]],
        ["Skor CVSS (vektor)", "[9.8]  ([CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H])"],
        ["CVE terkait", "[CVE-AAAA-NNNN]"],
        ["Status KEV / EPSS", "[Terbukti dieksploitasi (KEV, tgl) / EPSS 0.xx, persentil xx]"],
        ["CWE", "[CWE-NN - Nama]"],
        ["MITRE ATT&CK", "[TNNNN[.NNN] - Nama teknik; taktik]"],
        ["Status", "[Terbuka / Dalam perbaikan / Terverifikasi tutup]"],
      ].map(([k, v]) => new TableRow({ children: [cell(k, 2600, { fill: LIGHT, bold: true }), cell(Array.isArray(v) ? [new Paragraph({ spacing: { after: 0 }, children: v })] : v, W - 2600)] })),
    }),
    gap(),
    ...[
      ["Deskripsi", "[Apa kelemahannya, bagaimana ditemukan, langkah pembuktian secara ringkas. Pakai bahasa yang dapat diverifikasi ulang.]"],
      ["Lokasi", "[URL / IP:port / komponen / versi]"],
      ["Bukti", "[Tangkapan layar, keluaran perintah (kredensial dan data pribadi disamarkan). Beri keterangan gambar.]"],
      ["Dampak", "[Dampak terhadap kerahasiaan, integritas, ketersediaan; skenario penyerang yang realistis.]"],
      ["Rekomendasi", "[Langkah perbaikan spesifik, mitigasi sementara, dan kontra-ukuran D3FEND bila relevan.]"],
      ["Referensi", "[NVD, advisori vendor, CISA KEV, OWASP, ATT&CK, D3FEND]"],
    ].flatMap(([k, v]) => [new Paragraph({ keepNext: true, spacing: { before: 100, after: 40 }, children: [run(k, { bold: true, color: NAVY })] }), P([field(v)])]),
  ];
}
const sec5 = [H1("5. Temuan dan Analisis Risiko"), guide("Salin blok temuan di bawah untuk tiap temuan. Urutkan dari severity tertinggi."), ...finding(1, "[Judul temuan 1]"), brk(), ...finding(2, "[Judul temuan 2]"), brk()];

// ---------- 6 CTI ----------
const sec6 = [
  H1("6. Intelijen Ancaman Siber (CTI)"),
  guide("Bagian ini opsional untuk laporan uji penetrasi, dan menjadi inti bila laporan berupa produk CTI. Setiap pernyataan harus dapat ditelusuri ke sumber dan diberi tingkat keyakinan."),
  H2("6.1 Ringkasan Intelijen"),
  kv([
    ["Pertanyaan intelijen (PIR)", "[mis. Ancaman apa yang paling mungkin menargetkan [sektor/aset] dalam [periode]?]"],
    ["Jenis produk", "[Strategis / Operasional / Taktis / Teknis]"],
    ["Penilaian utama", "[Satu kalimat kesimpulan analis]"],
    ["Tingkat keyakinan", "[Tinggi / Sedang / Rendah] - [alasan: kualitas dan jumlah sumber, kesenjangan]"],
    ["Periode data", "[tgl] s.d. [tgl]"],
    ["Label TLP", "TLP:[AMBER+STRICT / AMBER / GREEN / CLEAR]"],
  ]),
  gap(),
  H2("6.2 Lanskap dan Profil Aktor"),
  table(
    ["Atribut", "Isi"],
    [["Nama / alias aktor", "[...]"], ["Motivasi", "[Finansial / Spionase / Hacktivism / Lainnya]"], ["Target sektor dan wilayah", "[...]"], ["Kemampuan / kecanggihan", "[...]"], ["Kampanye terkait", "[...]"], ["Keterkaitan dengan organisasi", "[Mengapa relevan untuk organisasi ini]"]],
    [3000, W - 3000]
  ),
  gap(),
  H2("6.3 Alur Serangan dan Pemetaan MITRE ATT&CK"),
  guide("Sisipkan diagram alur serangan (mis. dari Attack Flow) sebagai gambar, lalu rinci per tahap di tabel."),
  table(
    ["Taktik", "Teknik (ID)", "Bagaimana dipakai", "Bukti / sumber", "Deteksi / mitigasi (D3FEND)"],
    [
      ["Initial Access", "[T1190 Exploit Public-Facing Application]", "[...]", "[...]", "[...]"],
      ["Execution", "[T1059 ...]", "[...]", "[...]", "[...]"],
      ["Lateral Movement", "[T1021 ...]", "[...]", "[...]", "[...]"],
      ["Impact", "[T1486 ...]", "[...]", "[...]", "[...]"],
    ],
    [1500, 2100, 2100, 1700, W - 7400]
  ),
  gap(),
  H2("6.4 Kerentanan yang Dieksploitasi dan Prioritasnya"),
  table(
    ["CVE", "Produk / versi", "CVSS", "EPSS", "KEV", "Aset terdampak", "Prioritas"],
    [["[CVE-...]", "[...]", "[9.8]", "[0.97]", "[Ya]", "[...]", "[P1]"], ["[CVE-...]", "[...]", "[7.5]", "[0.02]", "[Tidak]", "[...]", "[P3]"]],
    [1500, 2000, 800, 900, 1000, 1900, W - 8100]
  ),
  gap(),
  H2("6.5 Indikator Kompromi (IoC)"),
  guide("Bagikan sesuai TLP. Sebut kepercayaan dan masa berlaku tiap indikator; hindari indikator usang yang memicu positif palsu."),
  table(
    ["Jenis", "Nilai (didefanging)", "Konteks", "Pertama / terakhir terlihat", "Keyakinan"],
    [["IP", "[203[.]0[.]113[.]5]", "[C2]", "[tgl / tgl]", "[Sedang]"], ["Domain", "[contoh[.]com]", "[phishing]", "[...]", "[...]"], ["Hash SHA-256", "[...]", "[malware]", "[...]", "[...]"], ["URL", "[hxxps://...]", "[...]", "[...]", "[...]"]],
    [1300, 2800, 2000, 2000, W - 8100]
  ),
  gap(),
  H2("6.6 Rekomendasi Deteksi dan Mitigasi"),
  bullet([field("[Aturan deteksi (Sigma / SIEM) untuk teknik ... ]")]),
  bullet([field("[Pemblokiran IoC dan pemantauan retrospektif selama ... hari]")]),
  bullet([field("[Kontra-ukuran D3FEND: ... ]")]),
  H2("6.7 Kesenjangan Intelijen dan Batasan"),
  P([field("[Apa yang belum diketahui, sumber yang belum terjangkau, asumsi yang dipakai. Tandai penilaian yang berubah bila ada data baru.]")]),
  brk(),
];

// ---------- 7 + lampiran ----------
const sec7 = [
  H1("7. Kesimpulan dan Tindak Lanjut"),
  P([field("[Ringkas kesimpulan, tingkat risiko keseluruhan, dan rencana uji ulang (retest) setelah perbaikan.]")]),
  table(["Tindakan", "Penanggung jawab", "Tenggat", "Status"], [["[...]", "[unit]", "[tgl]", "[...]"], ["Uji ulang temuan Kritis/Tinggi", "[penguji]", "[tgl]", "[...]"]], [4200, 2200, 1500, W - 7900]),
  gap(),
  H1("Lampiran"),
  H2("Lampiran A. Bukti Pendukung"),
  guide("Log mentah, tangkapan layar penuh, keluaran pemindai. Samarkan kredensial dan data pribadi."),
  H2("Lampiran B. Metodologi Skor dan Sumber Data"),
  P([field("[Versi CVSS, sumber EPSS/KEV dan tanggal ambil data, versi ATT&CK/CWE/CAPEC/D3FEND, tanggal indeks korpus CTI.]")]),
  H2("Lampiran C. Klasifikasi Dokumen dan TLP"),
  table(
    ["Label", "Arti"],
    [
      ["RAHASIA", "Hanya untuk penerima yang tercantum pada distribusi."],
      ["TLP:RED / AMBER+STRICT", "Hanya penerima yang disebut; tidak dibagikan ke luar organisasi."],
      ["TLP:AMBER", "Terbatas pada organisasi penerima dan pihak yang perlu tahu untuk bertindak."],
      ["TLP:GREEN", "Komunitas terkait; tidak untuk publikasi umum."],
      ["TLP:CLEAR", "Tidak ada batasan pengungkapan."],
    ],
    [3000, W - 3000]
  ),
  gap(),
  H2("Lampiran D. Glosarium"),
  table(["Istilah", "Arti"], [["CVSS", "Common Vulnerability Scoring System, skor keparahan teknis."], ["EPSS", "Exploit Prediction Scoring System, peluang eksploitasi dalam 30 hari."], ["KEV", "Known Exploited Vulnerabilities, katalog CISA kerentanan yang terbukti dieksploitasi."], ["CWE", "Daftar jenis kelemahan perangkat lunak."], ["ATT&CK", "Basis pengetahuan taktik dan teknik penyerang oleh MITRE."], ["IoC", "Indicator of Compromise, jejak teknis tanda kompromi."]], [2200, W - 2200]),
];

const header = new Header({
  children: [
    new Paragraph({
      border: { bottom: { style: BorderStyle.SINGLE, size: 6, color: NAVY, space: 4 } },
      tabStops: [{ type: D.TabStopType.RIGHT, position: W }],
      children: [run("RAHASIA", { bold: true, color: RED, size: 18 }), run("  |  [Judul laporan]", { size: 18, color: GREY }), new TextRun({ text: "\t[No. dokumen]", font: FONT, size: 18, color: GREY })],
    }),
  ],
});
const footer = new Footer({
  children: [
    new Paragraph({
      border: { top: { style: BorderStyle.SINGLE, size: 6, color: NAVY, space: 4 } },
      tabStops: [{ type: D.TabStopType.RIGHT, position: W }],
      children: [
        run("[Nama instansi], [situs web]", { size: 16, color: GREY }),
        new TextRun({ text: "\tHalaman ", font: FONT, size: 16, color: GREY }),
        new TextRun({ children: [PageNumber.CURRENT], font: FONT, size: 16, color: GREY }),
        new TextRun({ text: " dari ", font: FONT, size: 16, color: GREY }),
        new TextRun({ children: [PageNumber.TOTAL_PAGES], font: FONT, size: 16, color: GREY }),
      ],
    }),
  ],
});

const doc = new Document({
  creator: "[Penyusun]",
  title: "Template Laporan Keamanan Informasi dan CTI",
  styles: {
    default: { document: { run: { font: FONT, size: 22 } } },
    paragraphStyles: [
      { id: "Heading1", name: "Heading 1", basedOn: "Normal", next: "Normal", quickFormat: true, run: { font: FONT, size: 32, bold: true, color: NAVY }, paragraph: { spacing: { before: 280, after: 160 }, keepNext: true, outlineLevel: 0 } },
      { id: "Heading2", name: "Heading 2", basedOn: "Normal", next: "Normal", quickFormat: true, run: { font: FONT, size: 26, bold: true, color: NAVY }, paragraph: { spacing: { before: 220, after: 120 }, keepNext: true, outlineLevel: 1 } },
      { id: "Heading3", name: "Heading 3", basedOn: "Normal", next: "Normal", quickFormat: true, run: { font: FONT, size: 23, bold: true, color: GREY }, paragraph: { spacing: { before: 160, after: 80 }, keepNext: true, outlineLevel: 2 } },
    ],
  },
  numbering: {
    config: [
      { reference: "bul", levels: [{ level: 0, format: LevelFormat.BULLET, text: "•", alignment: AlignmentType.LEFT, style: { paragraph: { indent: { left: 540, hanging: 270 } } } }] },
      { reference: "rec", levels: [{ level: 0, format: LevelFormat.DECIMAL, text: "%1.", alignment: AlignmentType.LEFT, style: { paragraph: { indent: { left: 540, hanging: 360 } } } }] },
    ],
  },
  sections: [
    {
      properties: { titlePage: true, page: { size: { width: 11906, height: 16838 }, margin: { top: 1300, bottom: 1200, left: 1134, right: 1134 } } },
      headers: { default: header, first: new Header({ children: [new Paragraph({ children: [] })] }) },
      footers: { default: footer, first: new Footer({ children: [new Paragraph({ children: [run("[Nama instansi], [situs web]", { size: 16, color: GREY })] })] }) },
      children: [...cover, ...front, ...sec1, ...sec2, ...sec3, ...sec4, ...sec5, ...sec6, ...sec7],
    },
  ],
});

Packer.toBuffer(doc).then((b) => {
  fs.writeFileSync(process.argv[2], b);
  console.log("ok", b.length);
});
