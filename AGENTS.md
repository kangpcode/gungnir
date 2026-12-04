# Gungnir — Arsitektur & Spesifikasi Implementasi MVP (Rust)

> "Menggantikan kerumitan konfigurasi Nginx dan Traefik, menghilangkan kebutuhan `.htaccess` ala Apache, serta menghadirkan kecepatan eksekusi tingkat sistem (Rust) dengan pengalaman pengguna semudah Caddy."

Dokumen ini merangkum rancangan arsitektur sistem, justifikasi pemilihan **Rust**, struktur proyek Cargo, contoh konfigurasi `Gungnirfile`, benchmark kompetitor, serta roadmap pengembangan **Gungnir**. Seluruh kode sumber MVP berbasis **Rust** tersedia dalam arsip **`gungnir-mvp.zip`**.

### Posisi Gungnir di Ekosistem Web Server

| Aspek | Nginx / Traefik | Apache (`httpd`) | Caddy | **Gungnir (Rust)** |
| :--- | :--- | :--- | :--- | :--- |
| Konfigurasi | Blok verbose / YAML label kompleks | `httpd.conf` + `.htaccess` tersebar per folder | `Caddyfile` ringkas & deklaratif | `Gungnirfile` deklaratif, ringkas, validasi baris/kolom |
| Routing SPA & Static | Manual `try_files` & tuning header | Bergantung pada `mod_rewrite` / `.htaccess` | Native `try_files` | Native `try_files`, `ETag`/304, `.br`/`.gz` + Gzip |
| HTTPS & Sertifikat | Manual Certbot / integrasi eksternal | Manual / modul terpisah | Automatic HTTPS bawaan | Dynamic SNI (`Rustls`), ACME HTTP-01 + `tls internal` (`rcgen`) |
| Performa & Memori | Event-driven C / Go | Process/thread-based (berat) | Go runtime (GC) | **Rust (`Tokio` + `Hyper` + `ArcSwap`)**: Zero-GC, deterministik |

## 1. Pemilihan Bahasa & Justifikasi Teknis: Rust

**Gungnir** dibangun menggunakan **Rust (Edition 2021)** dengan fondasi **`Tokio`**, **`Hyper 1.x`**, **`Rustls`**, dan **`ArcSwap`**.

| Kriteria | Rust (`Tokio` + `Hyper` + `Rustls`) — **Pilihan Gungnir** | Go (`net/http` + GC) |
| :--- | :--- | :--- |
| Model I/O Konkuren | *Zero-cost* `async/await` di atas reactor `Tokio` (`epoll`/`kqueue`/`IOCP`), siap berevolusi ke `io_uring` tanpa mengubah arsitektur. | Goroutine (~2 KiB stack) di-multiplex ke OS thread oleh Go runtime scheduler. |
| Manajemen Memori & Tail Latency | **Tanpa Garbage Collector (Zero-GC):** *ownership* & *borrowing* menjamin memori dibebaskan secara deterministik tanpa *GC pause*, menjaga P99/P99.9 latency setara Nginx/C. | Membutuhkan GC pause dan alokasi stack per-goroutine yang membengkak di > 10.000 koneksi simultan. |
| Keamanan Memori & TLS | *Memory-safe* sejak waktu kompilasi (menghilangkan kelas bug *buffer overflow* / *use-after-free* yang kerap menyerang server C/C++); terminasi TLS murni Rust via `Rustls` + `ring`. | *Memory-safe* dengan runtime GC; terminasi TLS via `crypto/tls`. |
| Lock-Free Hot Reload | `ArcSwap<Router>` memungkinkan pertukaran tabel routing *lock-free* dengan overhead baca hampir nol di *hot path* Data Plane. | Menggunakan `atomic.Pointer[Router]`. |
| Binary Distribusi | Satu binary native teroptimasi (`LTO = "thin"`, `opt-level = 3`, `strip = true`), tanpa runtime VM maupun dependensi OS eksternal. | Satu binary statis, namun menyertakan Go runtime + GC. |

**Kesimpulan Arsitektural:** Memilih **Rust** membuat Gungnir tidak hanya menyamai kenyamanan konfigurasi Caddy, tetapi juga mampu bersaing langsung di kelas performa dan efisiensi RAM **Nginx** pada konkurensi ekstrem tanpa kompromi *garbage collection*.

## 2. Diagram Arsitektur Gungnir (ASCII)

Arsitektur **Gungnir** memisahkan secara tegas antara **Control Plane** (orkestrasi konfigurasi, validasi, TLS/ACME, sinyal OS, PID management) dengan **Data Plane** (jalur pemrosesan paket HTTP/HTTPS/WebSocket yang *async*, *non-blocking*, dan *lock-free*).

```text
                           +---------------------------------------------------+
                           |                 CLI / Operator (clap)             |
                           |   gungnir run | gungnir validate | gungnir reload |
                           +-------------------------+-------------------------+
                                                     | (SIGHUP / PID File)
                                                     v
+===================================================================================================+
|                                     CONTROL PLANE (Slow Path)                                     |
|                                                                                                   |
|  +------------------+    +--------------------+    +-------------------------------------------+  |
|  |   Gungnirfile    |--->| Lexer -> Parser -> |--->| Controller (src/controlplane/controller)  |  |
|  |  (Config File)   |    |     Validator      |    |  - Compile immutable Router snapshot      |  |
|  +------------------+    +--------------------+    |  - Update TLS/ACME domain policies        |  |
|                                                    |  - Lock-free ArcSwap::store()             |  |
|  +--------------------------------------------+    |  - Drop old Router -> auto-stop checkers  |  |
|  | TlsManager (src/controlplane/tls.rs)       |<---+-------------------------------------------+  |
|  |  - Rustls ResolvesServerCert (Dynamic SNI) |                                                   |
|  |  - ACME HTTP-01 Challenge Store            |                                                   |
|  |  - Custom PEM & Local rcgen ECDSA P-256    |                                                   |
|  +---------------------+----------------------+                                                   |
+========================|====================================|=====================================+
                         | (Arc<ServerConfig> / HTTP-01)      | (ArcSwap<Router>::store)
                         v                                    v
+===================================================================================================+
|                        DATA PLANE (Fast Path — Tokio + Hyper Non-Blocking)                        |
|                                                                                                   |
|   Client Traffic                                                                                  |
|   +------------+      +---------------------------+                                               |
|   | HTTP  :80  |----->| /.well-known/acme-* ?     |--[YES]--> ACME HTTP-01 Challenge Response     |
|   +------------+      | Else: 308 -> HTTPS :443   |                                               |
|                       +-------------+-------------+                                               |
|                                     | (308 Permanent Redirect)                                    |
|   +------------+      +-------------v-------------+      +-------------------------------------+  |
|   | HTTPS :443 |----->| tokio-rustls Termination  |----->| Hyper AutoConn (HTTP/1.1 & HTTP/2)  |  |
|   +------------+      | ALPN: h2, http/1.1        |      |  - Structured Tracing Logger        |  |
|                       +---------------------------+      |  - Upgrade-ready (WebSocket)        |  |
|                                                          +------------------+------------------+  |
|                                                                             |                     |
|                                                                             v                     |
|                                                          +-------------------------------------+  |
|                                                          | Lock-Free ArcSwap<Router> Snapshot  |  |
|                                                          |  1. Normalize Host -> Virtual Host  |  |
|                                                          |  2. Longest-Prefix Path Match       |  |
|                                                          +---------+-----------------+---------+  |
|                                                                    |                 |            |
|                         +------------------------------------------+                 |            |
|                         v                                                            v            |
|   +--------------------------------------------+     +-----------------------------------------+  |
|   | Static File Engine (Pengganti .htaccess)   |     | Reverse Proxy & Load Balancer           |  |
|   |  - Path traversal guard                    |     |  - Policy: Round Robin / Least Conn     |  |
|   |  - Native try_files ({path}, /index.html)  |     |  - Lock-free AtomicUsize + RAII Guard   |  |
|   |  - ETag & 304 Not Modified + Cache-Control |     |  - Active Tokio & Passive Health Checks |  |
|   |  - Pre-compressed .br/.gz + flate2 Gzip    |     |  - HTTP/1.1, HTTP/2 & WebSocket Tunnel  |  |
|   +--------------------------------------------+     +--------------------+--------------------+  |
|                                                                           |                       |
+===========================================================================|=======================+
                                                                            v
                                                       +-----------------------------------------+
                                                       |        Upstream Backend Pool            |
                                                       |  [Backend 1]  [Backend 2]  [Backend N]  |
                                                       +-----------------------------------------+
```

## 3. Struktur Direktori Proyek (Cargo)

```text
gungnir/
├── Cargo.toml                          # Manifest Rust 2021 (Tokio, Hyper, Rustls, ArcSwap, Clap)
├── Makefile                            # Target build (--release), test, validate, run, reload
├── README.md                           # Panduan cepat build & eksekusi
├── src/
│   ├── main.rs                         # CLI entrypoint (clap): run, reload, validate
│   ├── lib.rs                          # Ekspor modul crate gungnir
│   ├── config/
│   │   ├── mod.rs                      # Ekspor API konfigurasi
│   │   ├── ast.rs                      # Struct Config, GlobalConfig, SiteConfig, RouteConfig, TLS
│   │   ├── lexer.rs                    # Tokenizer Gungnirfile (# comment, quote, {path}, {})
│   │   ├── parser.rs                   # Recursive-descent parser Gungnirfile -> AST
│   │   └── validator.rs                # Validasi semantik & unit tests (cargo test)
│   ├── controlplane/
│   │   ├── mod.rs                      # Ekspor Control Plane
│   │   ├── controller.rs               # Lifecycle, PID file, SIGHUP hot reload, graceful shutdown
│   │   └── tls.rs                      # Dynamic SNI ResolvesServerCert, HTTP-01 store, rcgen CA
│   └── dataplane/
│       ├── mod.rs                      # Ekspor Data Plane
│       ├── server.rs                   # Tokio/Hyper HTTP (:80) & HTTPS (:443) listeners + ArcSwap
│       ├── router.rs                   # Immutable Router snapshot (host + longest-prefix match)
│       ├── static_files.rs             # Static engine: try_files, ETag/304, .br/.gz, flate2 Gzip
│       ├── proxy.rs                    # Reverse proxy Hyper (HTTP/1.1, HTTP/2, WebSocket tunnel)
│       └── balancer.rs                 # Lock-free Round Robin / Least Conn + async health checks
├── examples/
│   ├── Gungnirfile.prod                # Contoh konfigurasi produksi (Auto HTTPS, SPA, LB, WS)
│   ├── Gungnirfile.local               # Contoh lokal (port 8080/8443, tls internal)
│   └── www/
│       ├── index.html                  # Halaman contoh SPA/static
│       └── app.js                      # Aset statis contoh
└── bench/
    └── run_bench.sh                    # Skrip benchmark head-to-head (wrk / oha / hey)
```

## 4. Ringkasan Komponen Implementasi MVP

### CLI & Pengalaman Operator (`src/main.rs`)

* `gungnir validate -c Gungnirfile`: Melakukan *lexing*, *parsing*, dan validasi semantik dengan laporan baris/kolom yang presisi.
* `gungnir run -c Gungnirfile [--pid /tmp/gungnir.pid] [--json]`: Menjalankan Control Plane dan Data Plane di atas runtime multi-threaded `Tokio`, lengkap dengan *structured logging* (`tracing`).
* `gungnir reload [--pid /tmp/gungnir.pid]`: Mengirim sinyal `SIGHUP` ke PID proses Gungnir aktif untuk memicu *zero-downtime reload*.

### Mekanisme Zero-Downtime Hot Reload (`src/controlplane/controller.rs`)

1. Operator mengubah `Gungnirfile` lalu menjalankan `gungnir reload`.
2. Control Plane menangkap `SIGHUP` secara asinkron via `tokio::signal::unix`, lalu mem-parse dan memvalidasi konfigurasi baru sepenuhnya. Jika tidak valid, konfigurasi lama tetap berjalan.
3. Control Plane mengompilasi snapshot `Router` baru yang bersifat *immutable*.
4. Kebijakan TLS/SNI diperbarui pada `TlsManager`.
5. Data Plane mengganti pointer router secara atomik dan *lock-free* melalui `ArcSwap::store(Arc::new(new_router))`.
6. Koneksi aktif menyelesaikan request menggunakan `Arc<Router>` lama; begitu reference count `Arc` lama mencapai 0, `Drop` pada `LoadBalancer` otomatis menghentikan task *health checker* lama secara deterministik tanpa kebocoran memori.

### Optimasi Performa & Keamanan Memori

* **Zero-GC & RAII Connection Accounting (`src/dataplane/balancer.rs`):** `BackendGuard` memakai pola RAII (`Drop`) dengan `AtomicUsize` untuk menghitung *active connections* pada algoritma `least_conn` tanpa mutex.
* **WebSocket Bidirectional Tunnel (`src/dataplane/proxy.rs`):** Mendeteksi header `Upgrade: websocket`, meneruskan handshake `101 Switching Protocols`, lalu menyambungkan stream klien dan upstream via `tokio::io::copy_bidirectional`.
* **Pre-Compressed Static Assets (`src/dataplane/static_files.rs`):** Mendahulukan file *sidecar* `.br` (Brotli) dan `.gz` (Gzip) sebelum melakukan kompresi *on-the-fly* dengan `flate2`.

## 5. Contoh `Gungnirfile`

Berikut contoh `Gungnirfile` produksi (`examples/Gungnirfile.prod`):

```nginx
{
	http_port 80
	https_port 443
	auto_https on
	email ops@example.com
	cert_dir /var/lib/gungnir/certs
	pid_file /run/gungnir.pid
	read_timeout 15s
	write_timeout 60s
	idle_timeout 120s
}

# 1. Static Website dengan kompresi otomatis & Cache-Control
docs.example.com {
	tls auto
	compress
	root /var/www/docs
	cache_control "public, max-age=86400, immutable"
	header X-Content-Type-Options nosniff
	header X-Frame-Options DENY
	file_server
}

# 2. Modern SPA (React/Vue/Svelte) + API Reverse Proxy + WebSocket
app.example.com {
	tls auto
	compress
	root /var/www/app/dist
	try_files {path} {path}/ /index.html
	cache_control "public, max-age=3600"

	handle /api/* {
		reverse_proxy 10.0.1.10:8080 10.0.1.11:8080 10.0.1.12:8080 {
			lb_policy least_conn
			health_check /healthz 10s
			health_timeout 3s
			header_up X-Real-IP {remote_host}
		}
	}

	handle /ws/* {
		reverse_proxy 10.0.1.20:9000 10.0.1.21:9000 {
			lb_policy round_robin
			health_check /ready 5s
		}
	}

	file_server
}

# 3. API Gateway Murni
api.example.com {
	tls auto
	header Strict-Transport-Security "max-age=31536000; includeSubDomains"

	reverse_proxy 127.0.0.1:4001 127.0.0.1:4002 {
		lb_policy round_robin
		health_check /health 10s
	}
}
```

Untuk membangun dan menjalankan secara lokal:

```bash
unzip gungnir-mvp.zip && cd gungnir
cargo test
cargo build --release
./target/release/gungnir validate -c examples/Gungnirfile.local
./target/release/gungnir run -c examples/Gungnirfile.local
```

## 6. Roadmap Pengembangan Gungnir

| Fase | Target Fitur | Pendekatan Teknis & Ekosistem Rust |
| :--- | :--- | :--- |
| **Fase 2 — Protokol Modern & ACME Penuh** | **HTTP/3 (QUIC)** | Integrasi `quinn` + `h3` di Data Plane dengan header `Alt-Svc: h3=":443"; ma=2592000` dan dukungan 0-RTT. |
| **Fase 2 — Protokol Modern & ACME Penuh** | **ACME v2 Otomatis Penuh** | Integrasi `instant-acme` untuk penerbitan & pembaruan otomatis Let's Encrypt (HTTP-01, TLS-ALPN-01, dan DNS-01 wildcard). |
| **Fase 2 — Protokol Modern & ACME Penuh** | **Rate Limiting & Brotli/Zstd** | *Sharded Token Bucket* lock-free (`dashmap` / `governor`) per-IP/route + kompresi streaming `async-compression` (Brotli & Zstd). |
| **Fase 3 — Akselerasi & Zero-Copy** | **In-Memory Response Caching** | Cache *W-TinyLFU* (`moka`) untuk respons proxy & aset statis panas lengkap dengan `Stale-While-Revalidate` dan *request coalescing*. |
| **Fase 3 — Akselerasi & Zero-Copy** | **Zero-Downtime Binary Upgrade & `io_uring`** | *Socket descriptor passing* (`SO_REUSEPORT` / `SCM_RIGHTS`) ala Nginx serta backend `tokio-uring` untuk *zero-copy* Linux I/O. |
| **Fase 4 — Cloud-Native & Ekstensibilitas** | **Observability & Admin API** | Metrik Prometheus (`/metrics`), OpenTelemetry (`tracing-opentelemetry`), dan Admin API berbasis Unix socket. |
| **Fase 4 — Cloud-Native & Ekstensibilitas** | **WASM Plugin & Service Discovery** | Runtime WebAssembly (`wasmtime`) untuk middleware kustom sandboxed serta integrasi Kubernetes Endpoints / Consul. |

## 7. Benchmark Kompetitor & Target Performa Gungnir (Rust)

Perbandingan berikut menggunakan **data benchmark publik terverifikasi** dari kompetitor utama sebagai *baseline* objektif, diikuti target arsitektural **Gungnir (Rust)** serta skrip pengujian lokal (`bench/run_bench.sh`).

### A. Benchmark Reverse Proxy (Published Baseline)

| Web Server / Proxy | Throughput Plaintext (High Concurrency) — [daily.dev (2026)](https://daily.dev/posts/OyBxyh2gL) | RAM pada 10.000 Sockets — [daily.dev (2026)](https://daily.dev/posts/OyBxyh2gL) | Throughput 1 CPU Core — [Hostim.dev](https://hostim.dev/blog/reverse-proxy-showdown/) | Karakteristik Utama |
| :--- | :--- | :--- | :--- | :--- |
| **Nginx (C)** | ~142.500 req/s | ~28 MB | ~49.000 req/s | Throughput tertinggi & RAM sangat kecil; konfigurasi manual & tanpa Auto-HTTPS. |
| **Traefik (Go)** | ~104.100 req/s | ~168 MB | ~15.000 req/s | Kuat di Docker/Kubernetes; konsumsi RAM tertinggi & P95 lebih tinggi akibat GC + abstraksi provider. |
| **Caddy (Go)** | ~98.200 req/s | ~142 MB | ~11.000 req/s | Konfigurasi paling ramah & Auto-HTTPS; konsumsi RAM lebih tinggi di konkurensi besar (runtime Go). |
| **Gungnir (Rust MVP)** | *Belum diukur (target: setara kelas Nginx/Pingora)* | *Target: ~15–35 MB pada 10.000 sockets (Zero-GC)* | *Belum diukur (jalankan `bench/run_bench.sh`)* | Zero-GC Rust (`Tokio` + `Hyper` + `ArcSwap`), ergonomis `Gungnirfile` setara Caddy. |

### B. Benchmark Static File Serving (Published Baseline — VPS 4-Core, 400 Keep-Alive)

Berdasarkan pengujian VPS 4-core dengan 400 koneksi *keep-alive* simultan ([Nevacloud](https://nevacloud.com/blog/best-stack-untuk-vps-nginx-vs-apache-vs-caddy/)) serta *stress testing* 1.000–5.000 koneksi menggunakan Autocannon ([JISE UGM](https://journal.ugm.ac.id/v3/JISE/article/view/15011)):

| Web Server | Throughput Static File ([Nevacloud](https://nevacloud.com/blog/best-stack-untuk-vps-nginx-vs-apache-vs-caddy/)) | Penggunaan RAM ([Nevacloud](https://nevacloud.com/blog/best-stack-untuk-vps-nginx-vs-apache-vs-caddy/)) | Ketahanan Konkurensi Tinggi ([JISE UGM](https://journal.ugm.ac.id/v3/JISE/article/view/15011)) |
| :--- | :--- | :--- | :--- |
| **Nginx 1.25 (C)** | 78.000 req/s | 18 MB | Sangat tinggi (event-loop C, *zero-copy*) |
| **Caddy 2.7 (Go)** | 65.000 req/s | 32 MB | Baik di beban normal, menurun di lonjakan koneksi ekstrem |
| **Apache 2.4 (C)** | 42.000 req/s | 145 MB | Throughput stabil, tetapi memori membengkak ~8x dibanding Nginx |
| **Gungnir (Rust MVP)** | *Target: kelas Nginx (native compiled Rust)* | *Target: ~10–25 MB (Zero-GC)* | Async `Tokio` non-blocking + pre-compressed `.br`/`.gz` + `ETag`/304 |

### C. Mengapa Rust Menutup Gap Performa Terhadap Nginx?

* **Tanpa *GC Pause* & Tanpa Overhead Stack Goroutine:** Di atas 10.000 koneksi aktif, server berbasis Go (Caddy/Traefik) menanggung konsumsi RAM > 140 MB ([daily.dev](https://daily.dev/posts/OyBxyh2gL)). *Futures* Rust di atas `Tokio` berbentuk *state machine* berukuran ratusan byte tanpa GC, sehingga footprint RAM tetap datar mendekati Nginx.
* **Hot Path Bebas Lock:** Kombinasi `ArcSwap<Router>` untuk routing dan `AtomicUsize` untuk *load balancer* memastikan tidak ada kontensi `Mutex` antar-core CPU saat melayani ribuan request konkuren.

### D. Cara Menjalankan Benchmark Head-to-Head Secara Lokal

```bash
# 1. Build release binary Rust teroptimasi & jalankan Gungnir
cargo build --release
./target/release/gungnir run -c examples/Gungnirfile.local

# 2. Uji static file serving (4 thread, 400 koneksi, 30 detik)
bash bench/run_bench.sh http://127.0.0.1:8080/index.html gungnir-static 4 400 30s

# 3. Pantau RSS RAM secara real-time saat beban puncak
ps -o pid,rss,vsz,comm -p $(cat /tmp/gungnir.pid)
```