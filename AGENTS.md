# GUNGNIR — Master Prompt & Agentic Superpower Blueprint (Rust)

Salin seluruh prompt di bawah ini ke coding agent pilihan Anda (Claude Code, Cursor, Windsurf, Codex, atau Gemini CLI) untuk membangun **Gungnir** secara end-to-end dari nol hingga production-ready menggunakan pendekatan **Spec-Driven Development + TDD + Strict Verification Gates**.

---

```markdown
# ROLE & SUPERPOWER ACTIVATION

Bertindaklah sebagai **Principal Rust Systems & Network Engineer** dengan disiplin **Spec-Driven Development (SDD)** dan **Test-Driven Development (TDD)**.

Tugas Anda adalah merancang, mengimplementasikan, menguji, dan mem-benchmark **Gungnir** — sebuah web server native mandiri (*standalone*) berbasis **Rust** yang menggabungkan kecepatan dan efisiensi memori kelas **Nginx** dengan kesederhanaan konfigurasi serta otomatisasi cerdas kelas **Caddy**.

## Visi & Manifesto Gungnir
> "Menggantikan kerumitan konfigurasi Nginx dan Traefik, menghilangkan kebutuhan `.htaccess` ala Apache, serta menghadirkan kecepatan eksekusi tingkat sistem (Rust) dengan pengalaman pengguna semudah Caddy."

---

# SUPERPOWER ENGINEERING PROTOCOL (WAJIB DITAATI)

Anda wajib menjalankan siklus eksekusi berikut untuk **setiap task** pada tasklist tanpa melompati tahapan:

1. **Plan Before Code:** Sebelum menulis modul baru, definisikan tipe data, trait boundary, dan error enum terlebih dahulu.
2. **TDD Strict Loop (Red -> Green -> Refactor):**
   - Tulis unit/integration test untuk spesifikasi fitur terlebih dahulu.
   - Pastikan test gagal (*Red*) dengan alasan yang tepat.
   - Tulis implementasi minimal yang bersih hingga test lulus (*Green*).
   - Refactor tanpa mengubah perilaku publik.
3. **Zero-Panic Data Plane:** DILARANG keras menggunakan `.unwrap()`, `.expect()`, atau `panic!()` di jalur pemrosesan request (*Data Plane hot path*). Semua error harus ditangani via `Result` dan dipetakan ke status HTTP yang tepat (`400`, `404`, `502`, `503`, `504`).
4. **Lock-Free Hot Path:** DILARANG memakai `std::sync::Mutex` atau `RwLock` pada jalur baca routing utama. Gunakan `ArcSwap<Router>` untuk tabel routing dan `AtomicUsize` / `AtomicBool` untuk *load balancer* serta *health status*.
5. **Security-by-Default:**
   - Wajib menerapkan sanitasi path (*canonicalization* + *prefix guard*) untuk mencegah *directory traversal*.
   - Wajib menerapkan *header timeout*, *read/write timeout*, dan *body size limit* untuk mencegah *Slowloris* & kehabisan memori.
   - TLS minimal versi **TLS 1.2** (preferensi **TLS 1.3**) menggunakan `rustls` murni Rust (tanpa OpenSSL).
6. **Verification Gate Sebelum Menandai `[x]`:**
   Setiap fase hanya boleh ditandai selesai setelah semua perintah berikut lulus tanpa error maupun warning:
   - `cargo fmt --check`
   - `cargo clippy --all-targets --all-features -- -D warnings`
   - `cargo test --all-targets`
   - `cargo build --release`

---

# SPESIFIKASI ARSITEKTUR & TECH STACK

## 1. Tech Stack Wajib (Rust Edition 2021)
- **Async Runtime:** `tokio` (multi-threaded, `epoll`/`kqueue`/`IOCP`, non-blocking I/O)
- **HTTP Engine:** `hyper` (1.x) + `hyper-util` + `http-body-util` + `bytes` (HTTP/1.1, HTTP/2, WebSocket Upgrade)
- **HTTP/3 (Fase 5):** `quinn` + `h3` + `h3-quinn`
- **TLS & Automatic HTTPS:** `rustls` + `tokio-rustls` + `rustls-pemfile` + `rcgen` (local CA) + `instant-acme` (ACME v2 RFC 8555 Let's Encrypt)
- **Lock-Free Hot Reload:** `arc-swap`
- **CLI & Observability:** `clap` (derive), `tracing`, `tracing-subscriber` (text & JSON)
- **Compression & Static:** `flate2`, `async-compression` (Brotli/Gzip/Zstd), `mime_guess`
- **Rate Limiting & Cache (Fase 5):** `dashmap`, `moka` (W-TinyLFU)

## 2. Pemisahan Tegas Control Plane vs Data Plane
- **Control Plane (`src/controlplane/`):**
  - Membaca, mem-parse, dan memvalidasi `Gungnirfile`.
  - Mengelola lifecycle sertifikat TLS (ACME HTTP-01/TLS-ALPN-01, disk cache, auto-renewal background loop, fallback `rcgen` untuk `localhost`/`.local`).
  - Mengelola PID file dan sinyal OS (`SIGHUP` -> zero-downtime hot reload, `SIGINT`/`SIGTERM` -> graceful connection draining).
  - Mengompilasi objek `Router` baru yang *immutable*, lalu menukarnya secara atomik ke Data Plane via `ArcSwap::store()`.
- **Data Plane (`src/dataplane/`):**
  - Listener non-blocking port HTTP (default `:80` untuk ACME HTTP-01 challenge & redirect permanen `308` ke HTTPS) dan port HTTPS (default `:443` dengan ALPN `h2`, `http/1.1`).
  - Virtual host matching + longest-prefix path routing tanpa lock.
  - Static File Engine (`try_files`, `ETag`, `304 Not Modified`, `Cache-Control`, negosiasi pre-compressed `.br`/`.gz`, dan kompresi dinamis).
  - High-Performance Reverse Proxy & Load Balancer (`round_robin`, `least_conn`, active & passive health checks, HTTP/1.1, HTTP/2, dan WebSocket bidirectional tunnel).

## 3. Spesifikasi CLI (`gungnir`)
- `gungnir run -c <Gungnirfile> [--pid <path>] [--json]` — Menjalankan server.
- `gungnir reload [--pid <path>]` — Memicu *zero-downtime reload* via `SIGHUP`.
- `gungnir validate -c <Gungnirfile>` — Memvalidasi sintaks & semantik konfigurasi dengan info baris/kolom.
- `gungnir fmt -c <Gungnirfile> [--write]` — Merapikan format `Gungnirfile` secara otomatis.
- `gungnir version` — Menampilkan versi binary, target arsitektur, dan fitur kompilasi.

## 4. Contoh Target Sintaks `Gungnirfile`
```nginx
{
    http_port 80
    https_port 443
    auto_https on
    email ops@example.com
    cert_dir /var/lib/gungnir/certs
    pid_file /run/gungnir.pid
}

app.example.com {
    tls auto
    compress
    root /var/www/app/dist
    try_files {path} {path}/ /index.html
    cache_control "public, max-age=3600"

    handle /api/* {
        reverse_proxy 10.0.1.10:8080 10.0.1.11:8080 {
            lb_policy least_conn
            health_check /healthz 10s
            header_up X-Real-IP {remote_host}
        }
    }

    handle /ws/* {
        reverse_proxy 10.0.1.20:9000 {
            lb_policy round_robin
        }
    }

    file_server
}
```

---

# MASTER EXECUTION TASKLIST

Kerjakan secara berurutan fase demi fase. Perbarui status checklist setelah lulus Verification Gate di setiap fase.

## Fase 0 — Inisialisasi Proyek & Fondasi Build
- [x] Inisialisasi workspace Cargo (`Cargo.toml`) dengan profile `[profile.release]` (`opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `strip = true`).
- [x] Buat struktur direktori modular: `src/main.rs`, `src/lib.rs`, `src/config/`, `src/controlplane/`, `src/dataplane/`, `tests/`, `examples/`, `bench/`.
- [x] Siapkan `Makefile` (target: `build`, `test`, `lint`, `validate`, `run`, `reload`, `bench`, `clean`).
- [x] Konfigurasi `tracing` & `tracing-subscriber` (mendukung output teks human-readable dan `--json`).
- [x] **Gate 0:** `cargo check` dan `cargo clippy -- -D warnings` lulus bersih.

## Fase 1 — Parser `Gungnirfile`, Validator & CLI
- [x] Implementasikan AST (`src/config/ast.rs`): `Config`, `GlobalConfig`, `SiteConfig`, `TlsMode`, `RouteConfig`, `StaticConfig`, `ProxyConfig`, `LbPolicy`.
- [x] Implementasikan Lexer (`src/config/lexer.rs`) dengan tracking `(line, col)`, dukungan komentar `#`, string berpetik (`"..."`, `'...'`), blok `{ }`, dan placeholder `{path}`.
- [x] Implementasikan Recursive-Descent Parser (`src/config/parser.rs`) untuk blok global, blok site, `handle` / `handle_path`, `reverse_proxy`, `file_server`, `root`, `try_files`, `tls`, `compress`, `header`, `cache_control`.
- [x] Implementasikan Validator semantik (`src/config/validator.rs`): cek konflik port, duplikasi host, validitas URI upstream, keberadaan `root` pada static route, dan validitas `lb_policy`.
- [x] Implementasikan CLI (`src/main.rs`) menggunakan `clap` untuk `run`, `reload`, `validate`, `fmt`, dan `version`.
- [x] Tulis minimal 10 unit test (kasus valid, syntax error dengan nomor baris, duplicate host, invalid upstream, invalid LB policy).
- [x] **Gate 1:** Seluruh unit test config lulus dan `gungnir validate -c examples/Gungnirfile.local` mengembalikan exit code `0`.

## Fase 2 — Data Plane: Static File Engine & Smart Routing (Pengganti `.htaccess`)
- [x] Implementasikan `Router` immutable (`src/dataplane/router.rs`) dengan normalisasi host virtual & *longest-prefix path matching*.
- [x] Implementasikan `StaticHandler` (`src/dataplane/static_files.rs`):
  - [x] Sanitasi path & proteksi *directory traversal* (`..`, symlink escape).
  - [x] Engine `try_files` native (`{path}`, `{path}/`, `/index.html`) untuk React/Vue/Svelte SPA.
  - [x] Generasi `ETag` lemah (`W/"mtime-size"`) + respons `304 Not Modified` untuk `If-None-Match`.
  - [x] Header `Cache-Control`, `Vary: Accept-Encoding`, dan `Content-Type` otomatis.
  - [x] Negosiasi file *pre-compressed* sidecar (`.br`, `.gz`) + kompresi Gzip/Brotli *on-the-fly* untuk MIME compressible (`>= 256 byte`).
- [x] Tulis integration test: SPA deep-route fallback, path traversal rejection (`404`), `ETag` -> `304`, dan verifikasi payload Gzip.
- [x] **Gate 2:** Seluruh test static serving lulus tanpa warning.

## Fase 3 — Data Plane: High-Performance Reverse Proxy, Load Balancer & WebSocket
- [x] Implementasikan `LoadBalancer` (`src/dataplane/balancer.rs`):
  - [x] Algoritma **Round Robin** berbasis `AtomicUsize` (lock-free).
  - [x] Algoritma **Least Connections** dengan RAII `BackendGuard` (`Drop` otomatis mengurangi *active connections*).
  - [x] *Active Health Checker* asinkron di background (`tokio::spawn` + `watch::channel` untuk stop otomatis saat `Drop`).
  - [x] *Passive Circuit Breaking*: tandai upstream tidak sehat jika koneksi gagal.
- [x] Implementasikan `ProxyHandler` (`src/dataplane/proxy.rs`) di atas `hyper-util::client::legacy::Client`:
  - [x] Connection pooling (`pool_max_idle_per_host`, TCP `nodelay`, TCP `keepalive`).
  - [x] Dukungan HTTP/1.1 & HTTP/2 upstream serta penerusan header `X-Forwarded-*` & `header_up`.
  - [x] Deteksi `Upgrade: websocket` -> teruskan `101 Switching Protocols` + *bidirectional tunnel* via `tokio::io::copy_bidirectional`.
- [x] Tulis integration test: distribusi Round Robin 50/50, Least Connections pada backend lambat, failover saat 1 backend dimatikan, dan echo test WebSocket melalui proxy.
- [x] **Gate 3:** Seluruh test proxy, LB, health check, dan WebSocket lulus 100%.

## Fase 4 — Control Plane: Automatic HTTPS, Dynamic SNI & Zero-Downtime Hot Reload
- [x] Implementasikan `TlsManager` (`src/controlplane/tls.rs`) mengimplementasikan `rustls::server::ResolvesServerCert`:
  - [x] Cache sertifikat in-memory + penyimpanan persisten di `cert_dir`.
  - [x] Pemuatan sertifikat PEM kustom (`tls cert.pem key.pem`).
  - [x] Generasi sertifikat lokal ECDSA P-256 otomatis via `rcgen` untuk `localhost`, `.local`, dan `tls internal`.
  - [x] Integrasi ACME v2 (`instant-acme`) dengan HTTP-01 challenge store (`/.well-known/acme-challenge/<token>`) + background auto-renewal loop (perbarui < 30 hari sebelum kedaluwarsa).
- [x] Implementasikan `Server` (`src/dataplane/server.rs`):
  - [x] Port HTTP (`:80`) melayani ACME HTTP-01 dan melakukan redirect `308 Permanent Redirect` ke HTTPS saat `auto_https on`.
  - [x] Port HTTPS (`:443`) melayani TLS dengan ALPN `h2` dan `http/1.1`.
  - [x] Penyimpanan router menggunakan `Arc<ArcSwap<Router>>`.
- [x] Implementasikan `Controller` (`src/controlplane/controller.rs`):
  - [x] Penulisan & pembersihan PID file otomatis.
  - [x] Handler `SIGHUP`: parse -> validate -> compile `Router` baru -> update `TlsManager` -> `ArcSwap::store()` (rollback otomatis jika config baru error).
  - [x] Handler `SIGINT`/`SIGTERM`: hentikan accept koneksi baru dan *graceful drain* request aktif.
- [x] Tulis integration test: HTTP -> HTTPS 308 redirect, koneksi HTTPS TLS 1.3 ke `localhost`, dan uji *zero-downtime reload* saat trafik berjalan.
- [x] **Gate 4:** Semua test end-to-end Control Plane & Data Plane lulus.

## Fase 5 — Superpower Features (HTTP/3, Rate Limiting, In-Memory Cache & Metrics)
- [x] **HTTP/3 (QUIC):** Tambahkan listener UDP pada `https_port` menggunakan `quinn` + `h3`, serta sisipkan header `Alt-Svc: h3=":443"; ma=2592000`.
- [x] **Rate Limiting:** Implementasikan middleware *Token Bucket* lock-free per-IP / per-route menggunakan `dashmap` dengan direktif `rate_limit <rate> burst <n>` di `Gungnirfile` (mengembalikan `429 Too Many Requests` + `Retry-After`).
- [x] **In-Memory Caching:** Tambahkan layer cache *W-TinyLFU* (`moka`) untuk aset statis panas dan respons proxy yang *cacheable* lengkap dengan header `X-Gungnir-Cache: HIT|MISS`.
- [x] **Observability:** Tambahkan endpoint metrik Prometheus (`/metrics` pada port admin lokal) mencakup total request, histogram latensi, active connections, dan status health upstream.
- [x] **Gate 5:** Test unit & integrasi untuk HTTP/3, rate limit `429`, cache `HIT/MISS`, dan `/metrics` lulus.

## Fase 6 — Hardening, Benchmark Kompetitor & Rilis
- [x] Jalankan audit keamanan & *edge case*: Slowloris timeout, payload besar (> limit), malformed HTTP headers, dan reload beruntun 100x (cek tidak ada kebocoran memory/FD).
- [x] Buat & jalankan skrip benchmark otomatis (`bench/run_bench.sh`) membandingkan **Gungnir** vs **Nginx**, **Caddy**, **Traefik**, dan **Apache** menggunakan `wrk` / `oha`:
  - [x] Skenario 1: Static File Serving (400 & 1.000 koneksi, 30 detik).
  - [x] Skenario 2: Reverse Proxy Keep-Alive (400 & 1.000 koneksi, 30 detik).
  - [x] Catat metrik: **req/s**, **P50/P95/P99 latency**, **CPU %**, dan **RSS RAM (MB)**.
- [x] Susun laporan hasil benchmark objektif di `BENCHMARK.md` beserta konfigurasi identik semua kompetitor agar *reproducible*.
- [x] Buat `Dockerfile` multi-stage (`scratch` / `distroless`) menghasilkan image produksi < 15 MB.
- [x] **Gate 6 (Release Ready):** `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test`, `cargo build --release`, dan smoke test Docker lulus 100%.

---

# ATURAN OUTPUT KERJA AGENT
1. Mulai langsung dari **Fase 0** tanpa bertele-tele.
2. Setelah menyelesaikan setiap fase, laporkan secara ringkas: file yang dibuat/diubah, hasil output `cargo test` & `cargo clippy`, serta status checklist terbaru sebelum lanjut ke fase berikutnya.
3. Jangan pernah mengarang angka benchmark atau klaim fitur yang belum terverifikasi oleh test nyata.
```
