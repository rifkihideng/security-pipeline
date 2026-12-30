# Automated DevSecOps Security Pipeline (GitHub Actions)

Pipeline keamanan **production-oriented** yang berjalan otomatis setiap `push`,
`pull request`, `workflow_dispatch`, dan `schedule` (cron). Seluruh tools bersifat
open-source, action di-pin ke commit SHA, dan menggunakan permission **least
privilege**.

> ⚠️ Repositori ini menyertakan [`sample-app/`](./sample-app) yang **sengaja dibuat
> rentan** untuk membuktikan pipeline benar-benar mendeteksi kerentanan. Hapus
> folder tersebut (dan panggilan DAST-nya) sebelum digunakan di repositori produksi.

---

## Daftar isi

1. [Apa yang di-scan](#apa-yang-di-scan)
2. [Struktur folder](#struktur-folder)
3. [Integrasi ke repositori GitHub](#integrasi-ke-repositori-github)
4. [Cara membaca hasil scanning](#cara-membaca-hasil-scanning)
5. [Security gate (kebijakan pass/fail)](#security-gate-kebijakan-passfail)
6. [Menguji bahwa pipeline mendeteksi kerentanan](#menguji-bahwa-pipeline-mendeteksi-kerentanan)
7. [DAST active scan (staging)](#dast-active-scan-staging)
8. [E2E transaction testing (Playwright)](#e2e-transaction-testing-playwright)
9. [Secret yang perlu dikonfigurasi](#secret-yang-perlu-dikonfigurasi)
10. [Versi tools (di-pin)](#versi-tools-di-pin)
11. [Best practices yang diterapkan](#best-practices-yang-diterapkan)

---

## Apa yang di-scan

| Kategori | Tool | Output |
| --- | --- | --- |
| **SAST** | [Semgrep](./.semgrep/rules/javascript.yaml) | JSON, SARIF (GitHub Security tab) |
| **SAST** | [CodeQL](.github/workflows/security-sast.yml) | SARIF (GitHub Security tab) |
| **Secret** | [Gitleaks](./.gitleaks.toml) | JSON, SARIF — scan git history + working tree |
| **Secret** | TruffleHog (verified) | JSON (raw secret di-strip sebelum disimpan) |
| **Kualitas kode** | [ESLint](./eslint.config.mjs) (JS/TS) | JSON, SARIF |
| **Kualitas kode** | [Ruff](./ruff.toml) (Python) | JSON, SARIF |
| **Kualitas kode** | [`scripts/quality_analysis.py`](./scripts/quality_analysis.py) | JSON — kompleksitas, duplikasi, dead code |
| **SCA** | [OSV-Scanner](.github/workflows/dependency-scanning.yml) | JSON, SARIF |
| **SCA** | OWASP Dependency-Check | HTML, JSON, SARIF |
| **SCA** | [Dependabot](./.github/dependabot.yml) | Otomatis buka PR update |
| **DAST** | [OWASP ZAP Baseline](.github/workflows/dast.yml) | HTML, JSON, Markdown |
| **DAST (aktif)** | [OWASP ZAP Full Scan](.github/workflows/dast-active.yml) | HTML, JSON, Markdown — staging only |

## Struktur folder

```
.
├── .github/
│   ├── workflows/
│   │   ├── security-pipeline.yml      # Workflow utama (orchestrator + gate)
│   │   ├── security-sast.yml          # Reusable: Semgrep + CodeQL
│   │   ├── secret-scanning.yml        # Reusable: Gitleaks + TruffleHog
│   │   ├── code-quality.yml           # Reusable: ESLint + Ruff + kompleksitas
│   │   ├── dependency-scanning.yml    # Reusable: OSV-Scanner + Dependency-Check
│   │   ├── dast.yml                   # Reusable: ZAP baseline (passive)
│   │   ├── dast-active.yml            # Standalone: ZAP full scan (manual, staging)
│   │   ├── pipeline-tests.yml         # Self-test: validasi scanner mendeteksi issue
│   │   └── sonarqube.yml              # Opsional: SonarQube Cloud + Quality Gate
│   ├── codeql/codeql-config.yml       # Konfigurasi CodeQL (paths-ignore)
│   └── dependabot.yml                 # Dependabot (npm + pip + github-actions)
├── .semgrep/
│   └── rules/
│       ├── javascript.yaml            # SQLi, XSS, cmd-injection, path traversal, dst.
│       └── python.yaml                # Idem untuk Python
├── configs/
│   ├── gate/
│   │   ├── security-gate.json         # Kebijakan severity (fail/warn/info)
│   │   └── allowlist.json             # Exclusion untuk finding yang diketahui
│   ├── zap/zap-rules.conf             # Override rule ZAP (informational noise)
│   └── dependency-check/
│       └── dependency-check-suppressions.xml
├── scripts/
│   ├── reportlib.py                   # Normalisasi semua format laporan
│   ├── security_gate.py               # Agregasi + gate + dashboard + fail-closed
│   ├── summarize.py                   # Ringkasan per-job
│   ├── quality_analysis.py            # Kompleksitas/duplikasi/dead code
│   ├── redact_trufflehog.py           # Hapus nilai raw secret
│   └── detect_languages.py            # Auto-deteksi bahasa & scanner yang wajib
├── tests/                             # Test suite pipeline (unit + integrasi)
│   ├── fixtures/                      # Fixture rentan + aman (JS/Python/secret/quality)
│   ├── test_reportlib.py              # Normalisasi severity, CVSS, loader
│   ├── test_security_gate.py          # Gate per severity, allowlist, fail-closed
│   ├── test_scanners.py               # Deteksi nyata tiap scanner (FP/FN)
│   ├── test_reports.py                # Validasi SARIF/HTML + non-leakage secret
│   └── test_error_handling.py         # Scanner failure != aman
├── sample-app/                        # Aplikasi demo yang sengaja rentan
│   ├── server.js                      # Node/Express (SQLi, XSS, cmd-inj, ...)
│   ├── Dockerfile
│   └── python/app.py                  # Modul Flask rentan + requirements.txt
├── eslint.config.mjs                  # Konfigurasi ESLint (flat config)
├── ruff.toml                          # Konfigurasi Ruff
├── sonar-project.properties           # Konfigurasi SonarQube Cloud (tanpa secret)
├── .gitleaks.toml                     # Konfigurasi Gitleaks (default + custom)
└── docs/SECURITY-PIPELINE.md          # Dokumentasi lengkap
```

## Integrasi ke repositori GitHub

1. **Salin seluruh isi repositori ini** ke root repositori target, atau buat
   repositori baru:
   ```bash
   git init
   git add .
   git commit -m "feat: add DevSecOps security pipeline"
   git branch -M main
   git remote add origin https://github.com/<org>/<repo>.git
   git push -u origin main
   ```

2. **(Opsional, disarankan)** Set secret untuk mempercepat Dependency-Check:
   - Dapatkan API key gratis di https://nvd.nist.gov/developers/request-an-api-key
   - Tambahkan secret repositori bernama `NVD_API_KEY`
     (Settings → Secrets and variables → Actions → New repository secret).

3. **(Opsional untuk DAST aktif)** Buat GitHub Environment bernama `staging`
   (Settings → Environments → New environment → `staging`), lalu tambahkan
   **required reviewers**. Environment ini melindungi [`dast-active.yml`](.github/workflows/dast-active.yml)
   sehingga scan aktif butuh approval manual.

4. **Aktifkan code scanning (disarankan):** pastikan fitur *Advanced Security* /
   *Code scanning* aktif di Settings → Code security and analysis. SARIF dari
   Semgrep, CodeQL, Gitleaks, OSV-Scanner, dan Dependency-Check otomatis muncul
   di tab **Security → Code scanning**.

5. **Wajibkan status check (disarankan):** di branch protection rules, wajibkan
   check `Security gate & report` agar PR dengan finding CRITICAL/HIGH tidak bisa
   di-merge.

Pipeline akan langsung berjalan pada push pertama, PR, tombol *Run workflow*
(Actions → Security Pipeline), dan setiap Senin 03:00 UTC.

## Cara membaca hasil scanning

Setiap kali selesai, tersedia beberapa lapis hasil:

1. **GitHub Actions Summary** — setiap job menulis ringkasan Markdown-nya sendiri;
   job *gate* menulis **dashboard konsolidasi** (total per severity, per tool,
   dan tabel finding).
2. **Artifacts** (pada halaman run → Artifacts):
   - `semgrep-results`, `codeql-results`, `gitleaks-results`, `trufflehog-results`,
     `eslint-results`, `ruff-results`, `quality-results`, `osv-results`,
     `dependency-check-results`, `zap-results`.
   - `security-summary` → `security-summary.md` (dashboard) dan
     `security-summary.json` (machine-readable).
3. **GitHub Security tab → Code scanning** — semua SARIF (Semgrep, CodeQL,
   Gitleaks, OSV-Scanner, Dependency-Check) dengan lokasi file:baris dan severity.
4. **HTML report** — Dependency-Check (`dependency-check-report.html`) dan ZAP
   (`zap-baseline.html`).

Contoh ringkasan gate:

| Severity | Count | Action |
| --- | --- | --- |
| CRITICAL | 0 | FAIL |
| HIGH | 6 | FAIL |
| MEDIUM | 3 | WARN |
| LOW | 1 | INFO |
| INFO | 1 | INFO |

## Security gate (kebijakan pass/fail)

Dikonfigurasi di [`configs/gate/security-gate.json`](./configs/gate/security-gate.json):

| Severity | Perilaku default |
| --- | --- |
| CRITICAL | **Pipeline gagal** |
| HIGH | **Pipeline gagal** |
| MEDIUM | Warning (bisa diubah ke `fail_on` agar ikut menggagalkan) |
| LOW / INFO | Informational |

### Mengelola finding yang sudah diketahui (allowlist)

Tambahkan entri di [`configs/gate/allowlist.json`](./configs/gate/allowlist.json):

```json
{
  "version": 1,
  "entries": [
    {
      "tool": "semgrep",
      "rule_id": "js-weak-crypto",
      "path": "legacy/*",
      "reason": "Legacy module, migration planned in JIRA-1234",
      "expires": "2027-12-31"
    }
  ]
}
```

- `tool`, `rule_id`, `path` mendukung wildcard (`*`).
- `expires` (opsional) memaksa peninjauan ulang otomatis.

**Proteksi bawaan:** allowlist **hanya bisa menekan MEDIUM ke bawah**. Upaya
menekan CRITICAL/HIGH **ditolak** dan tetap menggagalkan pipeline — exclusion
tidak dapat dipakai untuk menyembunyikan kerentanan berbahaya.

## Menguji bahwa pipeline mendeteksi kerentanan

Ada **dua lapis validasi** yang saling melengkapi:

1. **Automated self-test** — workflow
   [pipeline-tests.yml](./.github/workflows/pipeline-tests.yml) menjalankan
   [test suite](./tests/) yang mengeksekusi scanner sungguhan terhadap fixture
   yang sengaja dibuat rentan. Jika sebuah scanner regresi dan berhenti
   mendeteksi kerentanannya, self-test **gagal**. Jalankan manual:
   Actions → **Pipeline Self-Test** → Run workflow, atau lokal:

   ```powershell
   npm ci
   pip install ruff==0.17.8 semgrep==1.190.0
   # (opsional) tambahkan gitleaks + osv-scanner ke PATH
   python -m unittest discover -s tests -v
   ```

2. **Manual end-to-end** — `sample-app/` sengaja berisi kerentanan nyata.
   Jalankan pipeline (Actions → Security Pipeline → Run workflow) lalu periksa:

| Kategori | Yang harus terdeteksi | Tool |
| --- | --- | --- |
| SAST | SQL injection, XSS, command injection, path traversal, eval, hardcoded secret | Semgrep / CodeQL |
| Secret | `AKIAIOSFODNN7…`, `jwt-…`, `Sup3rSecret_…`, `sk_live_…` | Gitleaks / TruffleHog |
| Kualitas | `no-eval`, `security/detect-*`, S301/S307/S608, kompleksitas | ESLint / Ruff / quality_analysis |
| SCA | `express@4.17.1`, `requests@2.20.0`, `urllib3@1.24.1` (CVE nyata) | OSV-Scanner / Dependency-Check |
| DAST | Missing security headers, cookie tanpa Secure/HttpOnly | ZAP |

Karena `sample-app` memang rentan, verdict gate akan **FAIL** — itulah bukti
pipeline berfungsi. Untuk verifikasi lokal cepat tanpa GitHub:

```powershell
# SAST kualitas + lint
npx eslint . --config eslint.config.mjs
pip install ruff==0.17.8
ruff check . --config ruff.toml

# Analisis kompleksitas
python scripts/quality_analysis.py --root . --output results/quality.json

# Secret scanning (butuh git history)
git init; git add -A; git commit -m "init"
docker run --rm -v ${PWD}:/src -w /src ghcr.io/trufflesecurity/trufflehog:v3.101.0 git file:///src --no-update
```

> Gitleaks dapat diunduh dari https://github.com/gitleaks/gitleaks/releases dan
> dijalankan dengan `gitleaks detect --source . --redact --config .gitleaks.toml`.

## DAST active scan (staging)

Active scanning **mengubah** target, jadi dipisah dan hanya manual:

1. Actions → **Security - DAST Active Scan (staging only)** → Run workflow.
2. Isi `target_url` (mis. `https://staging.example.com`).
3. Environment `staging` meminta **approval reviewer** sebelum job berjalan.
4. Hasil: `zap-full-scan.html/json/md` + gate dijalankan terhadap hasilnya.

> **Jangan pernah** menargetkan production. Scan aktif hanya untuk environment
> yang secara eksplisit diizinkan.

## E2E transaction testing (Playwright)

Job `e2e-transaction-testing` di [`security-pipeline.yml`](.github/workflows/security-pipeline.yml)
menjalankan **satu siklus transaksi lengkap** terhadap demo app SwapAU
(`https://swapau-demo.panjipratamakurniawan001.workers.dev`) menggunakan tiga
akun demo: **Mei** (seller), **Tom** (buyer), dan **Priya** (second buyer).

Alur yang diuji (sesuai mekanisme nyata aplikasi buy/sell SwapAU):

1. **Seller login** — Mei login dan membuka dashboard seller.
2. **Create listing** — Mei membuat & memublikasikan listing *sell* (termasuk
   foto), memverifikasi listing muncul di *My listings* dan di hasil pencarian,
   lalu mencatat `listingId`.
3. **Buyer login & offer** — Tom mencari listing, membuka detail, membuat offer,
   dan mencatat `offerId` (transaction ID).
4. **Seller confirmation** — Mei menerima offer, lalu menandai listing
   **sold** (langkah penyelesaian transaksi pada alur buy/sell SwapAU).
5. **Buyer completion** — Tom memverifikasi offer berstatus *Accepted* dan email
   seller terlihat (status akhir transaksi).
6. **Second buyer validation** — Priya mencoba membeli listing yang sudah
   terjual; sistem menolak (listing *tidak tersedia*).

File test:

| File | Isi |
| --- | --- |
| [playwright.config.js](./playwright.config.js) | Konfigurasi Playwright (HTML report, trace/screenshot saat gagal) |
| [tests/e2e/auth.spec.js](./tests/e2e/auth.spec.js) | Login/logout, kredensial salah, redirect halaman terproteksi |
| [tests/e2e/transaction-cycle.spec.js](./tests/e2e/transaction-cycle.spec.js) | Siklus transaksi A–F + cleanup |
| [tests/e2e/security.spec.js](./tests/e2e/security.spec.js) | Unauthorized access, broken access control, IDOR, duplicate transaction, invalid state, parameter manipulation, session validation |
| [tests/e2e/helpers.js](./tests/e2e/helpers.js) | Helper login, pembuatan listing, dan penangkapan offer ID |
| [tests/e2e/fixtures/listing-photo.png](./tests/e2e/fixtures/listing-photo.png) | Gambar uji untuk field foto (wajib pada listing sell) |

Menjalankan secara lokal:

```powershell
# 1. Salin .env.example menjadi .env dan isi kredensial akun demo.
# 2. Install dependency + browser Playwright.
npm ci
npx playwright install chromium

# 3. Jalankan seluruh E2E test.
npm run test:e2e

# Variasi:
npx playwright test --headed            # tampilkan browser
npx playwright test tests/e2e/security.spec.js  # file tertentu
npm run test:e2e:report                 # buka HTML report terakhir
```

Menjalankan melalui GitHub Actions: **Actions → Security Pipeline → Run
workflow**, atau cukup push ke branch `main`/`master`/`develop`. Hasil tersedia
sebagai artifact `playwright-report` (HTML, termasuk screenshot & trace dari test
yang gagal).

> **Catatan keamanan:** kredensial akun demo **tidak pernah** di-hardcode.
> Test membaca environment variables / file `.env` (git-ignored). Di GitHub
> Actions, kredensial diambil dari repository secrets. Pengujian bersifat
> non-destruktif: hanya menyentuh tiga akun demo, dan listing uji dibatalkan
> (cleanup) di akhir siklus.

## Secret yang perlu dikonfigurasi

| Secret | Wajib? | Kegunaan |
| --- | --- | --- |
| `NVD_API_KEY` | Tidak | Mempercepat & merelakan rate-limit update NVD di Dependency-Check |
| `SONAR_TOKEN` | Tidak (hanya SonarQube Cloud) | Token autentikasi ke SonarQube Cloud |
| `SONAR_ORGANIZATION` | Tidak (hanya SonarQube Cloud) | Key organisasi SonarQube Cloud |
| `SONAR_PROJECT_KEY` | Tidak (hanya SonarQube Cloud) | Project key SonarQube Cloud |
| `SWAPAU_SELLER_EMAIL` | Ya (E2E) | Email akun demo Mei (seller) |
| `SWAPAU_SELLER_PASSWORD` | Ya (E2E) | Password akun demo Mei (seller) |
| `SWAPAU_BUYER_EMAIL` | Ya (E2E) | Email akun demo Tom (buyer) |
| `SWAPAU_BUYER_PASSWORD` | Ya (E2E) | Password akun demo Tom (buyer) |
| `SWAPAU_BUYER2_EMAIL` | Ya (E2E) | Email akun demo Priya (second buyer) |
| `SWAPAU_BUYER2_PASSWORD` | Ya (E2E) | Password akun demo Priya (second buyer) |
| `SWAPAU_BASE_URL` | Tidak (E2E) | Override URL demo app (default sudah diisi) |
| `GITHUB_TOKEN` | Tidak (otomatis) | Upload SARIF, download artifacts |

Jika secret E2E belum dikonfigurasi, job `e2e-transaction-testing` tetap berjalan
namun test yang membutuhkan kredensial di-*skip* (bukan gagal), sehingga pipeline
tidak terblokir. Secret **tidak pernah** diteruskan ke PR dari fork (default
GitHub), dan workflow tidak memakai `secrets: inherit` untuk menjaga least
privilege.

## Versi tools (di-pin)

| Komponen | Versi | Pin |
| --- | --- | --- |
| actions/checkout | v4 | `11d5960a...` (SHA) |
| actions/setup-node | v4 | `49933ea5...` (SHA) |
| actions/setup-python | v5 | `a26af69b...` (SHA) |
| actions/upload/download-artifact | v4 | `ea165f8d...` / `d3f86a10...` (SHA) |
| github/codeql-action | v3 | `107d1bed...` (SHA) |
| semgrep/semgrep | 1.190.0 | image tag |
| gitleaks | v8.30.1 | release binary + checksum SHA-256 |
| trufflesecurity/trufflehog | v3.101.0 | image tag |
| google/osv-scanner | v2.8.1 | release binary + checksum SHA-256 |
| owasp/dependency-check | 13.1.0 | image tag |
| ghcr.io/zaproxy/zaproxy | 2.17.1 | image tag |
| ruff | 0.17.8 | pip pin |
| eslint | 10.x | `package-lock.json` |

> Untuk memperbarui SHA pin di masa depan, jalankan:
> `gh api repos/<owner>/<repo>/commits/<tag> --jq .sha`.

## Best practices yang diterapkan

- ✅ **Least privilege**: workflow utama hanya `contents: read`; job yang
  mengunggah SARIF diberi `security-events: write` secara spesifik per-job.
- ✅ **Pin ke commit SHA** untuk semua GitHub Action.
- ✅ **Pin tool ke versi eksplisit** (+ verifikasi checksum SHA-256 untuk
  binary Gitleaks & OSV-Scanner).
- ✅ **Tidak expose secret ke fork PR** (tanpa `secrets: inherit`; secret hanya
  untuk `NVD_API_KEY` yang memang aman).
- ✅ **Timeout per job** (10–30 menit) dan **concurrency control**
  (`cancel-in-progress: false` agar hasil scan tidak hilang).
- ✅ **Job terpisah per kategori**; artifact terpisah per tool.
- ✅ **Redaksi secret**: Gitleaks `--redact`, TruffleHog di-strip `Raw`-nya —
  nilai secret tidak pernah tampil utuh di log/artifact.
- ✅ **DAST aktif dibatasi staging** + approval environment.
- ✅ **Exclusion tidak bisa menyembunyikan HIGH/CRITICAL**.
- ✅ **Fail-closed**: jika sebuah scanner wajib tidak menghasilkan laporan
  (crash/timeout), gate **gagal** — kegagalan scanner tidak pernah dianggap
  sebagai hasil "aman".

## Operasional

- **Auto-deteksi bahasa**: [`scripts/detect_languages.py`](./scripts/detect_languages.py)
  mendeteksi JS/TS & Python lalu menentukan bahasa CodeQL dan daftar scanner
  yang wajib menghasilkan laporan.
- **Command startup & health check DAST**: input `startup_command` dan
  `health_check_path` pada `dast.yml` (default: CMD Dockerfile + `/health`).
- **Caching dependency**: `actions/setup-node` (npm) + `actions/setup-python`
  (pip) + cache data NVD Dependency-Check.
- **Artifact retention**: semua hasil scan 30 hari (`retention-days: 30`).
- **Runtime requirement**: GitHub-hosted `ubuntu-latest` runner, Python 3.10+,
  Node 18+, Docker (untuk DAST/TruffleHog/Dependency-Check).
- **Troubleshooting**: lihat [docs/SECURITY-PIPELINE.md §8](./docs/SECURITY-PIPELINE.md#8-troubleshooting).

## SonarQube Cloud (opsional)

Analisis kualitas kode tambahan di [SonarQube Cloud](https://sonarcloud.io),
terpisah dari security pipeline (tidak mengganggu workflow existing):

- Konfigurasi: [sonar-project.properties](./sonar-project.properties) +
  [sonarqube.yml](./.github/workflows/sonarqube.yml).
- Mendukung branch `main`, `staging`, dan PR ke `main`.
- Job `sonarqube` (scan) + job `quality-gate` (poll API, gagal bila gate `ERROR`)
  siap dipakai sebagai required check untuk kelayakan deployment.
- Secret yang perlu ditambahkan: `SONAR_TOKEN`, `SONAR_ORGANIZATION`,
  `SONAR_PROJECT_KEY` (lihat [docs §13](./docs/SECURITY-PIPELINE.md#13-sonarqube-cloud-opsional)).

## Acceptance criteria (selesai bila…)

- ✅ Seluruh workflow dapat dijalankan (`security-pipeline.yml` + `pipeline-tests.yml`).
- ✅ Setiap scanner menghasilkan output valid (JSON/SARIF terverifikasi oleh test suite).
- ✅ Security Gate bekerja sesuai severity; CRITICAL/HIGH memblokir pipeline (exit 1).
- ✅ SARIF diunggah ke GitHub Security tab (Semgrep, CodeQL, Gitleaks, OSV-Scanner, Dependency-Check).
- ✅ DAST menguji aplikasi testing dengan health check sebelum scan.
- ✅ Secret tidak bocor ke log (redaksi + test `test_reports.py`).
- ✅ Hasil dapat diunduh (artifact per tool + `security-summary`).
- ✅ Berjalan di repo JS/Node.js dan Python (auto-deteksi).
- ✅ Terdokumentasi penuh.

Dokumentasi lengkap: [docs/SECURITY-PIPELINE.md](./docs/SECURITY-PIPELINE.md).
