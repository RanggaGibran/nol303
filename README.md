# nol303

Alat bantu riset OSINT pasif, pengecekan jaringan, dan kurasi antrean URL web ilegal untuk Tim Nol303.

## Arsitektur Singkat

- `native/` (`nol303-probe`, C++20 + `libcurl`): normalisasi URL sesuai aturan kompetisi, pengecekan DNS sistem vs DoH, pencatatan rantai redirect, inspeksi sertifikat TLS, dan fetch HTML read-only secara paralel.
- `src/nol303/` (Python): pengumpul kandidat dari sumber pasif (`crt.sh`, `urlscan.io`, crawler mirror publik, file `.txt`/`.csv`, dan adaptor Search API opsional), ekstraksi konten + skor heuristik + klasifikasi API OpenAI-compatible opsional, loop otomatis (`auto`), generator ringkasan laporan (`report`), antrean SQLite WAL, CLI, dan halaman web ringan untuk klaim batch tim.

## Setup

### 1. Build probe C++20

Butuh compiler C++20, CMake >= 3.20, `make`, dan `libcurl` (`libcurl4-openssl-dev` di Debian/Ubuntu).

```bash
cmake -S native -B native/build
cmake --build native/build -j4
```

### 2. Setup Python

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
cp .env.example .env
```

Isi variabel opsional di `.env` (seperti `AI_BASE_URL`, `AI_API_KEY`, `AI_MODEL`, atau `SEARCH_API_KEY`) jika memakai endpoint eksternal.

## Cara Pakai

```bash
# Inisialisasi database SQLite
.venv/bin/nol303 init-db

# Mode otomatis berkelanjutan (discover -> mirror expand -> verify tiap 5 menit)
.venv/bin/nol303 auto --interval 300

# Atau jalankan manual per tahap
.venv/bin/nol303 discover --source crtsh --limit 50
.venv/bin/nol303 discover --source urlscan --limit 50
.venv/bin/nol303 ingest seeds.txt
.venv/bin/nol303 verify --limit 100

# Ekspor batch maksimal 20 URL siap kirim (solo)
.venv/bin/nol303 export-batch --size 20 --by solo --out batch.txt
.venv/bin/nol303 mark-batch <batch_id> --status submitted

# Ringkasan status & laporan bahan write-up
.venv/bin/nol303 stats
.venv/bin/nol303 report --out laporan.md
```

Untuk kerja tim (2-4 orang) dan menjalankan di background Linux (`systemd --user`):

```bash
.venv/bin/nol303 serve --host 127.0.0.1 --port 3030

# Contoh setup background service di board Debian (opsional)
mkdir -p ~/.config/systemd/user
cp deploy/nol303-auto.service deploy/nol303-serve.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now nol303-auto nol303-serve
```

## Takedown

Modul takedown menyusun draf laporan resmi dan memberi ranking titik lemah operator (jalur uang, kontrol
domain, origin, blokir ISP). Lihat playbook lengkap di `docs/TAKEDOWN.md`.

```bash
.venv/bin/nol303 takedown-kit <domain> --live
.venv/bin/nol303 takedown-log <domain> --channel registrar --target "<Registrar>" --ref-id "<TIKET>"
.venv/bin/nol303 takedown-check <domain> --json
```

## Menjalankan Test

```bash
ctest --test-dir native/build --output-on-failure
.venv/bin/pytest -v
```
