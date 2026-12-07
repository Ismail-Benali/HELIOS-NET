# Benchmarks

HELIOS-NET publishes no fixed performance claim. This page records one
reproducible measurement and the command that produced it, so a number can be
replayed on the machine that matters instead of being copied from a blog post.

## How to reproduce

Build the native cores first; without them the dispatcher falls back to Python
and the numbers measure the fallback, not the intended path:

```bash
python -m pip install -r requirements-dev.txt
python build.py
python tools/bench.py --repeat 5 --markdown
```

`tools/bench.py` uses fixed synthetic input for every case, so two runs on the
same host are comparable and a slow result is the implementation rather than a
different workload. It reports the median of the timed runs. `--backend python`
forces the reference path; `--json` emits the same data for a release script.

Network throughput is measured separately against a host you own:

```bash
python tools/bench_scan.py --host 127.0.0.1 --ports 1-1024 --repeat 3
```

## Reference host

| Field | Value |
| --- | --- |
| Platform | Windows 11 (10.0.26200), AMD64 |
| Python | 3.12.0 |
| Native backends available | C, Rust, Go, Python |
| Date | 2026-11-19 |

## Results (5 runs, median)

| Case | Backend | Median (ms) | Workload |
| --- | --- | ---: | --- |
| `nmap-parse` | python | 48.15 | 5,000 ports from 500 hosts |
| `match-signatures` | c-native | 4.83 | 31 KiB text, 204 patterns |
| `fingerprint` | c-native | 0.50 | 31 KiB text, FNV-1a 32-bit |
| `graph-degree` | rust-native | 6.84 | 2,000 nodes, 8,000 edges |
| `graph-betweenness` | rust-native | 12.56 | 300 nodes, 1,200 edges |
| `graph-pagerank` | rust-native | 4.96 | 1,500 nodes, 7,499 edges |
| `graph-weighted-path` | rust-native | 3.74 | 1,500 nodes, 7,499 weighted edges |
| `graph-articulation` | rust-native | 6.65 | 1,500 nodes, 7,499 edges |
| `html-report` | python | 8.52 | 1,000 assets, 2,500 edges |

## Interpretation

- These are single-process, cold-CPU measurements of the library call only;
  they exclude interpreter startup, campaign orchestration and any socket work.
- `nmap-parse` and `html-report` have no native implementation. They are the
  Python cost of reading a document and writing a page, not a claim about the
  Python parser being slow.
- The difference between `auto` and `--backend python` is the point of the
  native cores. On this host, forcing Python moves fingerprinting from 0.50 ms
  to 50.42 ms, degree centrality from 6.84 ms to 27.43 ms, and betweenness from
  12.56 ms to 257.29 ms. PageRank drops from 29.02 ms to 4.96 ms, articulation
  from 10.70 ms to 6.65 ms, and weighted routing is already competitive at
  3.74 ms versus 5.04 ms because both run a heap-based search over the same
  graph. Matching barely moves because the Python implementation is already a
  tight loop over a small pattern set.
- Absolute numbers are not portable. Compare the same host across revisions;
  compare different hosts only in ratios.

## What is deliberately not benchmarked

- Live scanning against third-party hosts. Latency, loss and rate limits belong
  to the network, and scanning someone else's host to produce a table is not a
  benchmark, it is an unauthorized test.
- Daemon and long-running campaigns. Their cost is dominated by I/O and task
  scheduling, which needs a different harness than a single library call.


## Pipeline performance and reliability benchmark

The broader pipeline harness measures the components introduced after the
original native-core microbenchmarks:

- evidence correlation over multiple independent observations per asset;
- behavioral anomaly analysis over ordered endpoint observations;
- risk scoring using the anomaly engine output and preserving evidence provenance;
- temporal graph ingestion across ordered, complete snapshots;
- bounded temporal soak to verify per-subject history and event-retention limits;
- SQLite baseline, cycle, checkpoint, projection and audit persistence;
- explicit temporal recovery from the durable ledger (without collection);
- concurrent SQLite writers using independent monitoring identities.

Run a reproducible local measurement:

```bash
python tools/bench_pipeline.py --assets 250 --cycles 8 --repeat 5 --json \
  --output artifacts/pipeline-benchmark.json
```

For a larger stress profile:

```bash
python tools/bench_pipeline.py --assets 1000 --cycles 16 --repeat 7 \
  --output artifacts/pipeline-benchmark.json
```

The report includes median and nearest-rank p95 wall time, process CPU time,
throughput, and Python `tracemalloc` peak allocation. The memory number does
not include native allocations or represent process RSS. Snapshot generation
and initial recovery-ledger setup are outside the timed recovery interval;
persistence timings include database creation and the complete write path.
Every measured case receives one untimed warm-up.

All generated targets are under `example.test` and `10.0.0.0/8`, explicitly
authorized by the fixture scope. The harness is offline: it performs no DNS,
socket, port scan, or external network operation. CI runs a representative profile of 250 hosts across 8 cycles with 3 measured
runs on Linux and preserves its JSON report as an artifact. The harness caps
manual workloads at 10,000 hosts, 64 cycles, 25 repeats, and 50,000 host-cycles
to avoid accidental resource exhaustion. Larger profiles should
be compared on the same host and runner image; absolute timings are not portable.


## Archived pipeline performance report (2026-12-07)

The complete trilingual report, measured results, interpretation, methodology, limitations, and SVG charts are maintained in [Pipeline Performance & Reliability Report](PERFORMANCE-REPORT-2026-12-07.md).

The CI benchmark output is versioned as JSON at [data/pipeline-benchmark-2026-12-07.json](data/pipeline-benchmark-2026-12-07.json). The source run is [GitHub Actions #47927267853](https://github.com/Ismail-Benali/HELIOS-NET/actions/runs/47927267853). The report distinguishes measured timings from performance claims and records the runner environment and artifact provenance.
