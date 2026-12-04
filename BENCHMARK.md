# BENCHMARK

## Status

**No benchmark numbers are reported yet.** This repository was produced in a
sandbox without `wrk`/`oha` and without Nginx, Caddy, Traefik or Apache
installed, so running the comparison here would have produced numbers that
cannot be reproduced or trusted. The harness and identical configurations are
committed so the comparison can be run on a quiet benchmark host.

| Scenario | Gungnir | Nginx | Caddy | Traefik | Apache |
| --- | --- | --- | --- | --- | --- |
| Static, 400 conn, 30 s | not measured | not measured | not measured | not measured | not measured |
| Static, 1000 conn, 30 s | not measured | not measured | not measured | not measured | not measured |
| Proxy keep-alive, 400 conn | not measured | not measured | not measured | not measured | not measured |
| Proxy keep-alive, 1000 conn | not measured | not measured | not measured | not measured | not measured |

Metrics to record per run: **requests/second**, **P50/P95/P99 latency**,
**CPU %**, **RSS (MB)**.

## Reproducing

```bash
cargo build --release
cargo install oha                                    # or install wrk
docker compose -f bench/configs/docker-compose.yml up -d   # optional competitors
./bench/run_bench.sh
```

The harness:

1. Generates a 1 KiB document in `bench/www/index.html` (shared by all servers).
2. Runs Gungnir from `bench/configs/Gungnirfile.bench` on `:18080`, proxying
   `/api/*` to `127.0.0.1:19000`.
3. Runs each server with the same document root, keep-alive enabled and the same
   upstream, at concurrency 400 and 1000 for 30 seconds.
4. Saves raw load-generator output and `VmRSS`/CPU samples under
   `bench/results/`.

Competitor ports: Nginx `:18081`, Caddy `:18082`, Traefik `:18083`, Apache
`:18084`. Their configurations live next to `run_bench.sh` in `bench/configs/`.

## Rules for reporting results

- Run on an otherwise idle machine; pin CPU frequency if possible.
- Never compare a debug build, a different document size, or a run with TLS
  against a plaintext run.
- Report the exact `oha`/`wrk` invocation and the `nproc`/memory of the host.
- Numbers are only valid for the host that produced them.
