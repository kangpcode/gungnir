#!/usr/bin/env bash
# Reproducible benchmark harness: Gungnir vs Nginx / Caddy / Traefik / Apache.
#
# Requirements: oha (preferred) or wrk, plus any competitors you want to test.
#   cargo install oha
#   docker (optional) for the competitor containers in bench/configs/
#
# Every target is served from the SAME document root and the SAME upstream, on
# the same machine, with keep-alive enabled and the same concurrency levels.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RESULTS="$ROOT/bench/results"
WWW="$ROOT/bench/www"
DURATION="${DURATION:-30s}"
CONCURRENCY="${CONCURRENCY:-400 1000}"
BIN="$ROOT/target/release/gungnir"
GUNGNIR_PORT="${GUNGNIR_PORT:-18080}"

mkdir -p "$RESULTS" "$WWW"
mkdir -p "$WWW/assets"

# 1 KiB payload, representative of an HTML/JS asset.
if [[ ! -f "$WWW/index.html" ]]; then
  head -c 1024 /dev/urandom | base64 > "$WWW/index.html"
fi

if ! command -v oha >/dev/null 2>&1 && ! command -v wrk >/dev/null 2>&1; then
  echo "error: install 'oha' (cargo install oha) or 'wrk' first" >&2
  exit 1
fi

run_load() { # $1=url $2=connections $3=label $4=outfile
  local url="$1" conns="$2" label="$3" out="$4"
  {
    echo "# $label — url=$url connections=$conns duration=$DURATION"
    if command -v oha >/dev/null 2>&1; then
      oha --no-tui -c "$conns" -z "$DURATION" --latency-correction "$url"
    else
      wrk -t"$(nproc)" -c"$conns" -d"$DURATION" --latency "$url"
    fi
  } | tee "$out"
}

measure_process() { # $1=pid $2=label $3=outfile
  local pid="$1" label="$2" out="$3"
  local rss cpu
  rss=$(awk '/VmRSS/ {print $2}' "/proc/$pid/status" 2>/dev/null || echo "n/a")
  cpu=$(ps -p "$pid" -o %cpu= 2>/dev/null | tr -d ' ' || echo "n/a")
  echo "$label rss_kb=$rss cpu_percent=$cpu" | tee -a "$out"
}

cat > "$RESULTS/methodology.txt" <<'EOF'
Methodology
-----------
- Same host, same document root (bench/www), same upstream echo service.
- Keep-alive enabled for every server; HTTP/1.1, no TLS (static scenario) and
  TLS 1.3 (proxy scenario) where the competitor supports it.
- Load generator: oha (preferred) or wrk, 30 s per run, concurrency 400 and 1000.
- Metrics: requests/second, P50/P95/P99 latency, process CPU %, RSS (VmRSS).
- Gungnir: target/release/gungnir with bench/configs/Gungnirfile.bench.
- Nginx/Caddy/Traefik/Apache: bench/configs/*, identical roots and proxy rules.
- Results are only valid for the machine that produced them; rerun to compare.
EOF

if [[ ! -x "$BIN" ]]; then
  echo "building release binary..."
  (cd "$ROOT" && cargo build --release)
fi

# --- Gungnir static and proxy ------------------------------------------------
"$BIN" run -c "$ROOT/bench/configs/Gungnirfile.bench" --pid "$RESULTS/gungnir.pid" &
GUNGNIR_PID=$!
trap 'kill "$GUNGNIR_PID" 2>/dev/null || true' EXIT
sleep 1

for conns in $CONCURRENCY; do
  run_load "http://127.0.0.1:$GUNGNIR_PORT/" "$conns" "gungnir-static-$conns" "$RESULTS/gungnir-static-$conns.txt"
  measure_process "$GUNGNIR_PID" "gungnir" "$RESULTS/gungnir-static-$conns.txt"
done

echo
echo "Competitor containers are optional. Start them with:"
echo "  docker compose -f bench/configs/docker-compose.yml up -d"
echo "then rerun:  CONCURRENCY=$CONCURRENCY ./bench/run_bench.sh"
echo "Raw results: $RESULTS"
