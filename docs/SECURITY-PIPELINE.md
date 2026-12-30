# Dokumentasi Lengkap: Automated DevSecOps Security Pipeline

Dokumen ini menjelaskan fungsi setiap tools, desain workflow, pemetaan severity,
dan cara menyesuaikan pipeline. Ringkasan cepat tersedia di [README](../README.md).

---

## 1. Arsitektur

```
security-pipeline.yml (trigger: push / PR / dispatch / schedule)
│
├─► detect job                 ──► auto-deteksi bahasa + scanner wajib
├─► security-sast.yml          ──► Semgrep (container) + CodeQL
├─► secret-scanning.yml        ──► Gitleaks + TruffleHog
├─► code-quality.yml           ──► ESLint + Ruff + quality_analysis.py
├─► dependency-scanning.yml    ──► OSV-Scanner + Dependency-Check
├─► dast.yml                   ──► ZAP baseline (passive)  [skip saat PR]
│
└─► gate job
     ├─ download semua artifact "*-results"
     ├─ scripts/security_gate.py
     │    ├─ normalisasi (scripts/reportlib.py)
     │    ├─ fail-closed: laporan wajib hilang/rusak -> HIGH (scanner gagal ≠ aman)
     │    ├─ terapkan allowlist (tolak suppress HIGH/CRITICAL)
     │    ├─ hitung verdict (FAIL / WARN / PASS)
     │    └─ tulis security-summary.md + .json + GITHUB_STEP_SUMMARY
     └─ upload artifact "security-summary"

pipeline-tests.yml (trigger: PR / push / dispatch)  ← validasi pipeline itu sendiri
└─► self-test job ──► install scanner -> python -m unittest discover -s tests
```

Workflow `security-sast.yml`, `secret-scanning.yml`, `code-quality.yml`,
`dependency-scanning.yml`, dan `dast.yml` adalah **reusable workflows**
(`workflow_call`) sehingga bisa juga dipanggil satu per satu atau dari workflow
lain. `dast-active.yml` adalah workflow standalone (manual) khusus staging.

---

## 2. Fungsi setiap tools

### 2.1 Semgrep — SAST (pattern & taint analysis)
- Menjalankan `semgrep scan` dengan direktori rules lokal `.semgrep/rules/`
  (deterministik, versi-repo, offline).
- Aturan lokal ditulis dengan **taint mode** sehingga aliran data dari
  `req.query/params/body` ke sink berbahaya terdeteksi antar-baris (bukan sekadar
  pola literal).
- Kelas kerentanan yang dideteksi (JS & Python):
  SQL injection, XSS, command injection, path traversal, insecure
  deserialization, broken authentication (hardcoded credential), weak crypto,
  security misconfiguration (CORS), unsafe functions (`eval`, `exec`,
  `child_process`, `pickle.loads`, `yaml.load`), dan hardcoded secret.
- Output: `semgrep.json` (gate) + `semgrep.sarif` (GitHub Security tab).
- **Menambah ruleset registry** (mis. `p/security-audit`, `p/owasp-top-ten`):
  tambahkan argumen `--config` kedua di `security-sast.yml`. Tidak ada perubahannya
  secara default agar hasil stabil.

### 2.2 CodeQL — SAST (data-flow & taint mendalam)
- Analisis query oleh GitHub (`security-and-quality` pack) untuk JS/TS dan Python.
- `codeql-action/init` → `autobuild` → `analyze`; SARIF otomatis ke code scanning.
- `paths-ignore` di `.github/codeql/codeql-config.yml` mengecualikan
  `node_modules`, build artifacts, dan test directories.
- Ganti bahasa target lewat input `languages` di `security-pipeline.yml`.

### 2.3 Gitleaks — secret detection (git history)
- Binary v8.30.1 diunduh dan **diverifikasi checksum SHA-256** sebelum dipakai.
- `detect --log-opts="--all" --redact`: memindai seluruh **git history + working
  tree**, dan **me-redact** nilai secret pada semua output.
- Aturan: konfigurasi resmi Gitleaks (AWS key, GitHub token, JWT, private key,
  password generik, dsb.) + custom rules di `.gitleaks.toml`.
- Output: `gitleaks.json` (gate) + `gitleaks.sarif` (code scanning).
- `--exit-code 0`: scan tidak menggagalkan job — keputusan final di gate.

### 2.4 TruffleHog — secret verification (secondary)
- Container `v3.101.0`, mode `--only-verified` (hanya secret yang berhasil
  diverifikasi terhadap provider, mengurangi false positive).
- Memindai git history inkremental (base→head) di push/PR; full history saat
  schedule/dispatch.
- Output mentah (`Raw`) **dihapus** oleh `scripts/redact_trufflehog.py` sebelum
  disimpan — nilai secret tidak pernah masuk log/artifact.
- Finding verified → HIGH, unverified → MEDIUM.

### 2.5 ESLint — kualitas kode JS/TS
- Flat config di `eslint.config.mjs`: `@eslint/js` recommended +
  `eslint-plugin-security` + aturan struktur (complexity, max-depth,
  max-lines-per-function, max-params, camelcase, no-unused-vars, no-eval).
- Memberi **rekomendasi tanpa mengubah kode** (warning, bukan autofix).
- Output: `eslint.json` + `eslint.sarif`.

### 2.6 Ruff — kualitas & keamanan Python
- `ruff.toml` mengaktifkan pycodestyle/pyflakes (E,F,W), isort (I), pyupgrade
  (UP), bugbear (B), pylint (PL), dan **bandit (S)**.
- `[lint.mccabe] max-complexity = 10` untuk cyclomatic complexity.
- Rule bandit `S*` dipetakan ke severity gate (lihat §4), bukan semua HIGH.

### 2.7 `quality_analysis.py` — analisis struktural lintas-bahasa
- Tanpa dependensi, menggunakan `ast` untuk Python dan heuristik brace/regex
  untuk JS/TS.
- Mendeteksi: function terlalu panjang, file terlalu besar, nested condition
  dalam, cyclomatic complexity tinggi, duplicate code (6-baris window, lintas
  file), unused imports, dan god class.
- Hanya **melaporkan** — tidak pernah mengubah source code.

### 2.8 OSV-Scanner — SCA (database OSV)
- Binary v2.8.1 (checksum-verified), `scan source --recursive`.
- Mendeteksi CVE di npm/pip/lockfile dari database OSV.dev; menampilkan CVE ID,
  package, installed version, fixed version (jika ada), dan severity (CVSS).
- Output: `osv-scanner.json` + `osv-scanner.sarif`.

### 2.9 OWASP Dependency-Check — SCA (NVD)
- Container `owasp/dependency-check:13.1.0`, `--format HTML,JSON,SARIF`.
- Menampilkan CVE ID, package, CVSS score, CWE; `--enableRetired` menandai
  dependency yang sudah tidak dipelihara.
- `--failOnCVSS 11` menonaktifkan fail internal — gate yang memutuskan.
- `NVD_API_KEY` (opsional) mempercepat update database NVD.
- Suppression lokal: `configs/dependency-check/dependency-check-suppressions.xml`.

### 2.10 Dependabot — pembaruan dependensi otomatis
- `.github/dependabot.yml` untuk npm (root & sample-app), pip, dan
  `github-actions` (memperbarui SHA action). Membuka PR rutin berlabel
  `security`/`dependencies`.

### 2.11 OWASP ZAP — DAST
- **Baseline (pasif)**: aplikasi dibangun sebagai container di jaringan Docker
  terisolasi `zapnet`, dicek kesiapannya (`/health`), lalu `zap-baseline.py`
  dijalankan terhadap `http://target:8080`. Mendeteksi security misconfiguration,
  header HTTP yang kurang, masalah cookie (Secure/HttpOnly/SameSite), dan alert
  pasif lain. Output HTML/JSON/Markdown.
- **Full scan (aktif)**: `dast-active.yml` — manual, staging only, dilindungi
  environment approval.
- `configs/zap/zap-rules.conf` hanya menonaktifkan dua rule *informational* yang
  sangat noisy (Timestamp Disclosure, Suspicious Comments); semua rule lain
  default.

---

## 3. Pemetaan severity

Semua format laporan dinormalisasi ke satu kosakata: `CRITICAL / HIGH / MEDIUM /
LOW / INFO`.

| Tool | Sumber severity | Pemetaan |
| --- | --- | --- |
| Semgrep | `extra.severity` | ERROR→HIGH, WARNING→MEDIUM, INFO→LOW |
| CodeQL | `security-severity` | ≥9.0 CRITICAL, ≥7.0 HIGH, ≥4.0 MEDIUM, else LOW; non-security→INFO |
| Gitleaks | — | default HIGH (secret) |
| TruffleHog | `Verified` | true→HIGH, false→MEDIUM |
| ESLint | `severity` 1/2 | 2→MEDIUM, 1→LOW; `security/*`→MEDIUM |
| Ruff | rule code | S-injection/secret→HIGH, S-lain→MEDIUM, B→MEDIUM, E/F/W/PL→LOW, lain→INFO |
| OSV-Scanner | DB severity / CVSS | CRITICAL/HIGH/MEDIUM/LOW sesuai skor CVSS 3.x |
| Dependency-Check | `severity` | langsung (CRITICAL/HIGH/MEDIUM/LOW) |
| ZAP | `riskcode` | 3→HIGH, 2→MEDIUM, 1→LOW, 0→INFO |
| quality_analysis | bawaan | structural→MEDIUM/LOW |

Kebijakan gate di `configs/gate/security-gate.json`:

```json
{
  "fail_on": ["CRITICAL", "HIGH"],
  "warn_on": ["MEDIUM"],
  "info_on": ["LOW", "INFO"]
}
```

Untuk membuat MEDIUM ikut menggagalkan pipeline, pindahkan `"MEDIUM"` ke
`fail_on`.

---

## 4. Allowlist / exclusion (tanpa menyembunyikan bahaya nyata)

Ada **dua lapis** exclusion dengan tujuan berbeda:

1. **Allowlist gate** (`configs/gate/allowlist.json`) — untuk finding yang sudah
   ditelaah. Hanya dapat menekan `MEDIUM` ke bawah; `HIGH`/`CRITICAL` **ditolak**.
   Dukung `expires` agar wajib ditinjau ulang.
2. **Suppression khusus tool** (mis. `dependency-check-suppressions.xml` atau
   `zap-rules.conf`) — gunakan hemat dan hanya untuk noise/FP yang telah
   diverifikasi. Kebijakan "no HIGH/CRITICAL suppression" ditegakkan di gate,
   bukan di lapis ini, jadi selalu sertakan alasan tertulis.

Aturan praktis: exclusion boleh untuk false positive terverifikasi, bukan untuk
menunda perbaikan kerentanan nyata.

---

## 5. Model permission & keamanan

- Workflow utama `security-pipeline.yml`: `permissions: contents: read`.
- Reusable workflows menetapkan permission **per-job**:
  - `contents: read` di semua job.
  - `security-events: write` hanya di job yang mengunggah SARIF (Semgrep, CodeQL,
    Gitleaks, OSV-Scanner, Dependency-Check).
- Tidak ada `secrets: inherit`; `NVD_API_KEY` diteruskan eksplisit (opsional).
- Semua action di-pin ke **commit SHA**; binary diunduh dari release resmi dan
  diverifikasi **checksum SHA-256**; image Docker di-pin ke tag versi.
- Fork PR tidak menerima secret apa pun.
- `timeout-minutes` di setiap job; `concurrency` membatalkan run yang sama.
- DAST baseline hanya pada `push`/`schedule`/`dispatch` (tidak PR); DAST aktif
  terpisah + manual + environment-protected.

---

## 6. Cara menguji pipeline secara lokal

### 6.1 Kualitas kode
```powershell
npm ci
npx eslint . --config eslint.config.mjs
pip install ruff==0.17.8
ruff check . --config ruff.toml
python scripts/quality_analysis.py --root . --output results/quality.json
```

### 6.2 Secret scanning (perlu git history)
```powershell
git init; git add -A; git commit -m "init"
# Gitleaks (unduh binary dari release v8.30.1)
gitleaks detect --source . --redact --config .gitleaks.toml
# TruffleHog (Docker)
docker run --rm -v ${PWD}:/src -w /src ghcr.io/trufflesecurity/trufflehog:v3.101.0 git file:///src --no-update --only-verified
```

### 6.3 SCA
```powershell
# OSV-Scanner (unduh binary v2.8.1)
osv-scanner scan source --recursive .
# Dependency-Check
docker run --rm -v ${PWD}:/src -v ${PWD}/results:/report owasp/dependency-check:13.1.0 --scan /src --format ALL --out /report --failOnCVSS 11
```

### 6.4 DAST baseline
```powershell
docker build -t security-pipeline-target sample-app
docker network create zapnet
docker run -d --name target --network zapnet -p 8080:8080 security-pipeline-target
mkdir -p results
docker run --rm --network zapnet -u root -v ${PWD}/results:/zap/wrk:rw -v ${PWD}/configs/zap:/zap/config:ro ghcr.io/zaproxy/zaproxy:2.17.1 zap-baseline.py -t http://target:8080 -c /zap/config/zap-rules.conf -r zap-baseline.html -J zap-baseline.json -w zap-baseline.md -I
```
> `-u root` diperlukan karena image ZAP berjalan sebagai user `zap` (uid 1000)
> sedangkan direktori `results` dibuat oleh user lokal — tanpa ini ZAP gagal
> menulis laporan (`Permission denied: /zap/wrk/zap.yaml`).

### 6.5 Gate (lokal)
```powershell
python scripts/security_gate.py --reports-dir results --config configs/gate/security-gate.json
```

---

## 7. Menyesuaikan untuk bahasa lain

- **Go**: tambahkan `go` ke input `languages` CodeQL, aktifkan `golangci-lint` di
  `code-quality.yml` (pola yang sama dengan ESLint/Ruff), dan osv-scanner
  otomatis membaca `go.mod`/`go.sum`.
- **Java**: CodeQL `java`; SCA via Maven/Gradle lockfile (Dependency-Check
  native); kualitas via SpotBugs/Checkstyle.
- **Menambah bahasa Semgrep**: cukup tambahkan file rules baru di
  `.semgrep/rules/` (semgrep memuat seluruh file YAML di direktori itu).
- **SonarQube/SonarCloud (opsional)**: tambahkan job terpisah dengan action resmi
  Sonar dan token repositori; pipeline ini sudah menyediakan seluruh analisis
  dasar sehingga Sonar bersifat pelengkap.

## 8. Troubleshooting

| Gejala | Penyebab umum | Solusi |
| --- | --- | --- |
| Job CodeQL gagal upload SARIF | token kurang `security-events: write` | pastikan permission job tidak diubah |
| Dependency-Check lambat | update NVD tanpa API key | set secret `NVD_API_KEY` |
| DAST job gagal build | `sample-app` dihapus | set `app_context: ''` atau hapus panggilan `dast` di `security-pipeline.yml` |
| `dast-active` error environment | environment `staging` belum dibuat | buat environment, atau hapus baris `environment:` |
| Gate menolak suppress HIGH | memang didesain | perbaiki kerentanan, jangan di-allowlist |
| ESLint "No files matching" | repo tanpa file JS | job otomatis skip via `hashFiles(...)` |
| Ruff local output UTF-16 (Windows PS) | redirect `>` PowerShell | gunakan `--output-file` atau jalankan di bash/GitHub runner |

## 9. Pembaruan versi tools

Pin SHA action: `gh api repos/<owner>/<repo>/commits/<tag> --jq .sha`.
Pin binary: perbarui URL release + nilai checksum pada langkah verifikasi.
Pin image: perbarui tag pada `uses`/`run` yang relevan. Dependabot
(`github-actions` ecosystem) akan mengirim PR untuk memperbarui referensi tag di
workflow; SHA tetap perlu diverifikasi manual.

---

## 10. Pipeline validation & reliability (test suite)

Pipeline tidak hanya "berjalan", tetapi **dibuktikan mendeteksi issue** melalui
test suite di [`tests/`](../tests/) yang dieksekusi oleh workflow
[`pipeline-tests.yml`](../.github/workflows/pipeline-tests.yml).

### 10.1 Apa yang diuji

| # | Requirement | Implementasi |
| --- | --- | --- |
| 1 | Kemampuan tiap scanner | `tests/test_scanners.py` menjalankan semgrep/ruff/eslint/gitleaks/osv-scanner/quality_analysis terhadap fixture rentan dan **assert finding muncul** |
| 2 | Secret dummy | `tests/fixtures/secrets/dummy-secrets.txt` (AWS contoh, ghp dummy, JWT, password, private key) → Gitleaks harus mendeteksi |
| 3 | SQLi & XSS pada app testing | `tests/fixtures/js/insecure.js` + `tests/fixtures/py/insecure.py` → semgrep/ruff harus mendeteksi `*-sql-injection` & `*-xss-reflected` |
| 4 | Dependency bervulnerabilitas | osv-scanner memindai `requests==2.20.0` + `urllib3==1.24.1` (CVE nyata) → harus ada hasil |
| 5 | Code complexity & duplicate | `tests/fixtures/quality/` → `quality_analysis.py` harus mendeteksi `duplicate-code` & `deep-nesting`; long-function di-generate saat runtime |
| 6 | Security Gate tiap severity | `tests/test_security_gate.py` — CRITICAL/HIGH→FAIL, MEDIUM→WARN, LOW/INFO→PASS |
| 7 | Validasi SARIF & HTML | `tests/test_reports.py` — struktur SARIF minimal + key `security-summary.json` |
| 8 | False positive & negative | fixture **aman** (`safe.js`/`safe.py`) assert TIDAK terdeteksi; fixture **rentan** assert TERdeteksi |
| 9 | Scanner error/timeout | `tests/test_error_handling.py` — laporan hilang/rusak → gate FAIL; exit-code scanner (findings=1 vs error=2) diverifikasi |
| 10 | Kegagalan scanner ≠ aman | `enforce_required_reports()` menambah finding `missing-report:*` HIGH bila scanner wajib tidak menghasilkan laporan |

### 10.2 Menjalankan test suite

```powershell
npm ci
pip install ruff==0.17.8 semgrep==1.190.0
python -m unittest discover -s tests -v
```

Di CI, `pipeline-tests.yml` meng-install semuanya (termasuk binary Gitleaks &
OSV-Scanner dengan verifikasi checksum) lalu menjalankan suite yang sama.

> **Prinsip**: vulnerability sengaja hanya ada di `tests/fixtures/` dan
> `sample-app/` (aplikasi demo). Fixture dikecualikan dari scan utama
> (`.semgrepignore`, `.gitleaks.toml`, `ruff.toml`, `eslint.config.mjs`,
> `codeql-config.yml`) agar pipeline produksi tidak bising.

---

## 11. Operational requirements

| Kebutuhan | Implementasi |
| --- | --- |
| Runtime & dependency | GitHub-hosted `ubuntu-latest`; Python 3.10+; Node 18+; Docker (DAST/TruffleHog/Dependency-Check). Semua dependency Python/Node dikunci di `ruff.toml`/`package-lock.json` |
| Konfigurasi JS/Node & Python | `eslint.config.mjs` (flat config) untuk JS/TS; `ruff.toml` (bandit+lint) untuk Python |
| Auto-deteksi bahasa | [`scripts/detect_languages.py`](../scripts/detect_languages.py) — menentukan bahasa CodeQL & daftar scanner wajib; dijalankan sebagai job `detect` |
| Command startup DAST | Input `startup_command` pada `dast.yml` (default: CMD/ENTRYPOINT Dockerfile) |
| Health check DAST | Input `health_check_path` (default `/health`); ZAP menunggu hingga aplikasi siap sebelum scan |
| Artifact retention | `retention-days: 30` pada semua artifact |
| Laporan tidak membocorkan secret | Gitleaks `--redact`; TruffleHog `Raw` dihapus oleh `redact_trufflehog.py`; diuji di `tests/test_reports.py` |
| Caching dependency aman | `actions/setup-node` cache npm + `actions/setup-python` cache pip + cache data NVD Dependency-Check (hanya data publik CVE) |
| Troubleshooting | §8 di atas |
| Scanner failure & partial scan | Exit-code policy (toleransi findings=1, gagal pada error≥2) + gate `fail-closed` via `--require` |

### Exit-code policy (fail-closed)

Setiap scanner memisahkan dua kondisi yang berbeda:

| Exit code | Arti | Perlakuan pipeline |
| --- | --- | --- |
| `0` | bersih (atau findings + `--json`) | lanjut — gate yang memutuskan |
| `1` | findings ditemukan | lanjut — gate yang memutuskan |
| `>=2` | scanner error (config rusak, crash, Docker error 125/126/127) | **job gagal** + gate melihat laporan hilang → FAIL |

---

## 12. Acceptance criteria

Proyek dianggap selesai apabila seluruh poin berikut terpenuhi (semua ✅ sudah
diimplementasikan dan diverifikasi):

- [x] Seluruh workflow dapat dijalankan (`security-pipeline.yml`, reusable workflows, `dast-active.yml`, `pipeline-tests.yml`).
- [x] Setiap scanner menghasilkan output yang valid — dibuktikan oleh `test_reportlib.py` + `test_reports.py`.
- [x] Security Gate bekerja sesuai severity — `test_security_gate.py` (CRITICAL/HIGH=FAIL, MEDIUM=WARN, LOW/INFO=INFO).
- [x] Temuan CRITICAL/HIGH memblokir pipeline — gate exit `1`.
- [x] SARIF diproses GitHub Security — Semgrep, CodeQL, Gitleaks, OSV-Scanner, Dependency-Check mengunggah SARIF ke code scanning.
- [x] DAST menguji aplikasi testing — ZAP baseline dengan build + health check; full scan staging-only.
- [x] Secret tidak bocor melalui log — redaksi + `test_reports.py`.
- [x] Hasil scanning dapat diunduh — artifact per tool + `security-summary`.
- [x] Berjalan di repo JavaScript/Node.js dan Python — auto-deteksi bahasa.
- [x] Seluruh proses terdokumentasi — README + dokumen ini.

---

## 13. SonarQube Cloud (opsional)

Analisis kualitas kode tambahan via [SonarQube Cloud](https://sonarcloud.io),
terpisah dari security pipeline sehingga tidak mengganggu workflow existing.

### 13.1 File yang terlibat

- [`sonar-project.properties`](../sonar-project.properties) — konfigurasi
  scanner (sources, exclusions, tests, python version). `sonar.organization`
  dan `sonar.projectKey` **tidak** ditulis di file; di-inject saat CI dari
  GitHub Secrets agar tidak tertanam di repository.
- [`.github/workflows/sonarqube.yml`](../.github/workflows/sonarqube.yml) —
  workflow dengan 2 job: `sonarqube` (scan) + `quality-gate` (poll API, hanya
  untuk push main/staging).

### 13.2 Secrets & variabel yang perlu ditambahkan

| Nama | Tipe | Wajib | Isi |
| --- | --- | --- | --- |
| `SONAR_TOKEN` | Secret | Ya | Token SonarQube Cloud (SonarCloud → My Account → Security → Tokens). **Jangan pernah** ditulis ke repository. |
| `SONAR_ORGANIZATION` | Secret/Variable | Ya | Key organisasi SonarQube Cloud (bukan nama tampilan). |
| `SONAR_PROJECT_KEY` | Secret/Variable | Ya | Project key hasil setup project di SonarQube Cloud. |

Cara menambah: repo → Settings → Secrets and variables → Actions →
New repository secret (atau Variables untuk yang bukan rahasia).

### 13.3 Cara menjalankan

1. Buat project di SonarQube Cloud (`https://sonarcloud.io/projects/create`).
2. Tambahkan ketiga secret/variabel di atas.
3. Push ke `main`/`staging` atau buka PR ke `main` — workflow `SonarQube Cloud`
   otomatis berjalan (atau jalankan manual lewat Actions → SonarQube Cloud).
4. Hasil & Quality Gate tampil di SonarQube Cloud; di GitHub, SonarQube Cloud
   juga mem-posting **check run** pada PR.

### 13.4 Quality Gate untuk deployment

Dua mekanisme siap pakai:

1. **Automatic check (disarankan untuk PR)** — SonarQube Cloud (GitHub App)
   mem-posting check run berstatus Quality Gate pada PR/commit. Jadikan check
   tersebut *required* di branch protection rules.
2. **Explicit poll (untuk gate deployment)** — job `quality-gate` memanggil
   `https://sonarcloud.io/api/qualitygates/project_status` dan **gagal** bila
   status `ERROR`. Jadikan job ini required check pada environment deployment
   (`main`/`staging`) agar rilis tidak lolos saat Quality Gate gagal.

### 13.5 Catatan & batasan

- PR dari **fork** tidak mendapat `SONAR_TOKEN` (keamanan default GitHub),
  sehingga job scan tidak berjalan pada PR fork. SonarQube Cloud tetap
  menganalisis PR fork lewat GitHub App-nya sendiri.
- Action yang dipakai adalah `sonarsource/sonarqube-scan-action` (v9.0.0, SHA
  `df8fcbf6...`). Action lama `sonarcloud-github-action` sudah **deprecated**.
- `sonarqube-quality-gate-action` tidak mendukung SonarQube Cloud (hanya Server/
  Community Build) — itulah sebabnya Quality Gate Cloud di-poll lewat API.

