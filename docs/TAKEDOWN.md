# Playbook Takedown Web Judol - Tim Nol303

Dokumen ini menjelaskan cara memakai modul `takedown` untuk memilih titik lemah operator dan
mengeksekusi takedown berlapis. Semua bukti bersifat pasif dan publik. Skor di sini adalah alat
prioritas internal, bukan klaim tambahan ke jury (klaim tetap mengikuti `OFFICIAL_ITEM_*`).

## 1. Prinsip: serang titik yang mahal diabaikan

Domain judol tidak dimatikan oleh satu email. Operator mengganti domain dalam hitungan jam, jadi
kemenangan nyata datang dari menekan **kontrol domain** dan **aliran uang**, bukan mengejar URL.
Urutan yang dipakai modul:

1. `payment_gateway` / `cekrekening`: ekor uang. Operator bisa ganti domain, tidak bisa ganti NMID/wajah PSP sesukanya.
2. `registrar`: kontrol domain. Bukti teknis yang tidak bisa dibantah (mis. `.git` bocor) mempercepat suspensi.
3. `hosting`: origin abuse, respons biasanya cepat bila IP origin tidak di belakang CDN besar.
4. `aduankonten`: blokir ISP domestik, tandem dengan jalur di atas agar situs hilang saat origin diperbaiki.
5. `cloudflare`: pelengkap, bukan harapan utama. CDN tidak menghakimi konten, hanya meneruskan.

## 2. Menghasilkan ranking titik lemah

```bash
# Dari cache DB (cepat, tanpa network)
.venv/bin/nol303 takedown-kit CL-0001-lead.bosgacor-sultan.com

# Live (kumpulkan bukti fresh <= 24 jam dulu)
.venv/bin/nol303 takedown-kit bosgacor-sultan.com --live

# Versi JSON untuk diproses skrip
.venv/bin/nol303 takedown-kit bosgacor-sultan.com --json
```

Output memuat blok `### Titik Lemah Prioritas ###` berisi `headline` dan `ranked_rails` dengan
`raw_score`, alasan deteksi, dan aksi yang disarankan. Lewat web, buka `http://192.168.100.30:3030/`,
isi seed domain, klik buat draf; panel "Prioritas Titik Lemah" tampil di atas draf.

Komponen skor yang dihitung otomatis (heuristik pasif):

- Registrar enterprise + email abuse RDAP tersedia: mudah dipicu, tapi sering lambat.
- Jalur publik bocor (`.git`, `.env`, log, dump, sourcemap): bukti yang tak bisa dibantah.
- Klaster besar (>= 10 domain): motif pelanggaran sistematis untuk aduan agregat.
- Cloudflare terdeteksi (NS/edge/IP): penalti, karena harus mendorong origin action.
- Rekening bank/e-wallet/QRIS/VA unik: menandakan jalur uang yang bisa dikunci di sumbernya.
- Prefix VA + nama gateway (Xendit/Midtrans/NicePay/dll) di konten: sinyal jalur PSP.

## 3. Eksekusi berlapis

Untuk tiap kanal, modul menyiapkan draf siap kirim (slot `rails`):

- `registrar`: email abuse berisi fakta DNS, arsip urlscan, kutipan konten, jalur bocor, dan daftar klaster.
- `cloudflare`: form abuse dengan target URL dan ringkasan klaster.
- `aduankonten`: laporan Kemkomdigi lengkap URL, klaster, dan jalur alternatif (WA Pengaduan/Stop Judol).
- `cekrekening`: daftar rekening/e-wallet/QRIS publik deposit.

Langkah eksekusi disarankan:

1. Jalankan `takedown-kit --live` untuk membekukan bukti (screenshot + permalink urlscan).
2. Kirim jalur cepat lebih dulu: registrar dan/atau hosting abuse.
3. Paralel: lapor `cekrekening` untuk merekening yang muncul, dan ajukan review ke gateway bila tampak.
4. Sertakan jalur `aduankonten` agar ISP ID memblokir saat origin diperbaiki.
5. Catat setiap nomor tiket agar bisa dibuktikan ke jury nanti.

## 4. Mencatat tiket & memverifikasi efek

```bash
# Simpan nomor tiket (registrar/aduankonten/cekrekening/hosting/other)
.venv/bin/nol303 takedown-log bosgacor-sultan.com --channel registrar \
  --target "NameCheap" --ref-id "NC-77120"

# Cek efek: NXDOMAIN vs ISP block vs masih hidup (max 60 detik)
.venv/bin/nol303 takedown-check bosgacor-sultan.com --json
```

Efek terdeteksi (`nxdomain`, `isp_blocked`) otomatis menandai log terkait. Untuk klaim dossier,
`ACT_NXDOMAIN`/`ACT_MULTIRAIL`/`ACT_TICKET` hanya diklaim bila ada `ref_id`, dan JURI items tidak
dibuat tanpa minimal satu item AUTO yang valid.

## 5. Disiplin bukti handbook

- Bukti harus fresh <= 24 jam saat submit final; ulangi `--live` bila hampir kedaluwarsa.
- `ai_used` wajib mencatat Netra (`deepseek/deepseek-v4.1-flash:uncensored`) sebelum submit final.
- Jangan commit `.zip`, folder `TECHNICAL HACKATHON 303 - IMPHNEN*`, `.env`, `data/`, `output/`, kredensial.
- Tidak memakai em-dash (U+2014) di kode maupun output.

## 6. Keterbatasan yang perlu diketahui

- Skor bersifat heuristik: kalibrasi ulang bobot `_RAIL_PROFILE` di `src/nol303/takedown.py` bila
  ada pola aktual dari lapangan (mis. registrar cepat vs lambat di dataset live).
- Deteksi gateway bergantung pada teks halaman; rekening sering dimuat dinamis, jadi `--live` dengan
  screenshot deposit lebih akurat daripada cache.
- IP-to-owner memakai prefix statis; ASN baru di luar daftar akan jatuh ke jalur registrar/aduankonten.

## 7. Investigasi: kita yang membuktikan, bukan sekadar melapor

Tujuan utama tim adalah **membuktikan** operator itu bisa dibobol, datanya bisa dibaca, dan siapa yang
bermain di belakangnya. Laporan ke registrar/Komdigi adalah konsekuensi, bukan tujuan. Saat `--live`,
pipeline menjalankan investigasi read-only yang masuk ke dossier:

- **Identitas operator** (`identity`): entitas PT/CV, NPWP, email/telepon resmi, alamat, dan listing
  Play Store yang menemukan "developer" aplikasinya. Termasuk tautan pencarian AHU untuk verifikasi.
- **Inkonsistensi klaim legal** (`legal_inconsistency`): mis. situs berbahasa Indonesia mengklaim
  lisensi PAGCOR/GLI asing, atau menyebut Syarat Ketentuan tanpa menyebut PT pemilik.
- **Akses internal & data terbaca** (`internal_data`, `readable_records`): engine yang lupa dikunci
  (Adminer, phpMyAdmin, Laravel Telescope/Horizon, Debugbar, `.git`, `.env`, backup `.sql`) lalu
  diikuti ke endpoint datanya untuk membuktikan record benar-benar terbaca (tabel user/bet/transaksi).

Item yang otomatis diklaim bila terbukti: `DEEP_DATA`, `DEEP_PMA`, `DEEP_SOURCE`, `LEGAL_INCONSISTENT`,
`ADS_STORE`. Halaman "Identitas Operator" dan "Akses Internal & Data Terbaca" masuk ke dossier.

Etika dan aturan yang dijaga: sepenuhnya read-only, dan PII (NIK 16 digit, nomor HP, email) **disamarkan**
di kutipan agar sesuai larangan handbook soal data pribadi sensitif. Panitia tetap bisa memverifikasi
bentuknya, tapi privasi pemain terjaga.

## 8. Validasi pra-upload portal (`claims.json` + `dossier.pdf`)

Sesuai ketentuan portal submit:

- `claims.json` maks 64 KB (`seed_domain`, `category_claim`, `found_at`, `claims`). Bisa upload file atau
  salin lewat tombol **Salin claims.json (Tempel isi)** di dashboard.
- `dossier.pdf` maks 25 MB, wajib punya text layer (bukan hasil scan), dan `evidence_page` cocok
  dengan halaman PDF.
- Nama pemilik & nomor rekening, e-wallet, atau NMID yang terpampang di halaman deposit boleh tampil.
  Data pribadi korban/pengguna (NIK, nomor HP pribadi, alamat, email) dan kredensial wajib diredaksi.

Cek bundle sebelum upload:

```bash
.venv/bin/nol303 validate output/dossiers/<SUB_ID>/claims.json output/dossiers/<SUB_ID>/dossier.pdf
```
