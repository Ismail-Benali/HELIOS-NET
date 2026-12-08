# SQLite Write Contention and Alert Index Write A/B — 2026-12-08

## Executive result

The latest successful CI run completed all 1,500 monitoring-cycle writes across 1/2/4/8 worker scenarios with zero lock failures. Median commit latency remained close to 1.8–1.9 ms, while P95 increased to 17.19 ms at four workers and 35.86 ms at eight workers. One earlier run did report a SQLite lock error at eight workers; the next instrumented run did not reproduce it.

The new three-key recent-alert index has a measurable write/storage cost in the isolated A/B: +17.2% median insert latency, +11.9% median update latency, 2.60× index bytes, and +16.4% database size before mutation. This must be weighed against the previously measured 14.8%–17.2% reduction in median alert-query latency.

These are synthetic offline microbenchmarks, not production performance guarantees.

## 1. Write-contention profile

### Method

- GitHub Actions ubuntu-24.04; SQLite settings read from the real MonitoringStore.
- SQLite journal mode DELETE, synchronous=FULL (PRAGMA value 2), busy_timeout=5000.
- 100 cycles per worker count, with separate monitoring identities and a fresh database for each scenario.
- Actual MonitoringStore.create_baseline and MonitoringStore.commit_cycle calls.
- Each worker commits cycles concurrently using a thread pool.
- No network access, automatic retries, or production setting changes.
- Latency includes validation, serialization, transaction work, and synchronous commit.

### Latest successful run

| Workers | Committed / expected | Failures | Median commit | P95 commit | Mean commit | Throughput |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 100 / 100 | 0 | 1.783 ms | 2.086 ms | 1.987 ms | 450.49 cycles/s |
| 2 | 200 / 200 | 0 | 1.858 ms | 2.359 ms | 4.200 ms | 416.41 cycles/s |
| 4 | 400 / 400 | 0 | 1.888 ms | 17.194 ms | 9.356 ms | 303.59 cycles/s |
| 8 | 800 / 800 | 0 | 1.790 ms | 35.859 ms | 14.509 ms | 405.38 cycles/s |

All 1,500 expected cycle rows were present. The median stayed relatively stable, but P95 and mean latency widened with concurrency. Throughput did not decline monotonically, so the results support a latency-tail observation rather than a claim of throughput collapse.

### Lock-error observation

A previous 100-cycle run failed once at eight workers with sqlite3.OperationalError: database is locked at MonitoringStore.commit_cycle while beginning an immediate transaction. The subsequent instrumented run completed all 800 eight-worker cycles without a lock failure. This is currently a non-reproducible observation, not a confirmed persistent defect. The benchmark now records lock/busy failures and incomplete commits instead of aborting before writing the report; it does not retry them.

## 2. Alert-index write and storage A/B

### Method

- Five trials per index, with execution order alternated between baseline and candidate.
- Each trial creates an isolated SQLite database with the same alert table definition and exactly one tested index.
- Seed 10,000 synthetic alerts; seed/setup cost is excluded from measured mutation latency.
- Insert 1,000 alerts in one explicit BEGIN IMMEDIATE transaction.
- Update all 11,000 rows in one explicit transaction, changing last_seen_sequence, occurrence_count, and last_seen_at.
- SQLite journal mode DELETE, synchronous=FULL.
- Database and index sizes measured after seeding and before mutation; final database size measured after mutation.

### Results

| Metric | Existing two-key index | Candidate three-key index | Candidate delta |
|---|---:|---:|---:|
| Insert median | 2.869 ms | 3.362 ms | +17.2% |
| Update median | 23.123 ms | 25.867 ms | +11.9% |
| Index size before mutation | 237,568 B | 618,496 B | 2.60× |
| Database size before mutation | 2,318,336 B | 2,699,264 B | +16.4% |
| Database size after mutation | 2,568,192 B | 3,018,752 B | +17.5% |

The candidate index stores the extra alert_id ordering key. That increases the index's own footprint substantially. The total database growth is smaller because the table and other structures dominate overall size.

### Interpretation

The read-side improvement is real for the tested query plan: the candidate removes SQLite's temporary B-tree sort and reduced median query latency by 14.8%–17.2% in the earlier A/B runs. The new write A/B shows a measurable cost: inserts and updates were slower in the medians, and the index itself occupied about 2.6 times as many bytes.

This is a trade-off, not an unconditional win. The index is justified when recent-alert reads are sufficiently frequent or latency-sensitive to offset the additional storage and write work. Real workload read/write ratios have not been measured here.

## 3. Correctness and operational constraints

- Contention benchmark verifies actual committed cycle row counts against expected counts.
- Alert-index A/B verifies all seeded and inserted rows remain present in both variants.
- Existing migration tests verify schema-v3 alert preservation when migrating to schema v4.
- No changes were made to transaction boundaries, synchronous=FULL, journal mode, or busy timeout.
- No automatic retries were introduced.
- No production data or network collection was used.

## 4. Limitations

- Synthetic local-filesystem workloads on GitHub-hosted runners.
- Contention results shown are one successful run per worker count; the earlier lock failure was not reproduced.
- Thread-level contention does not model multiple processes, long-running readers, network filesystems, or production scheduling.
- The index A/B measures batched insert and full-table update phases, not a complete monitoring workload or write amplification under mixed traffic.
- Absolute timings vary by runner and filesystem; compare relative results only within the same run methodology.

## 5. Next validation

1. Repeat the contention scenarios to determine whether the eight-worker lock event is reproducible.
2. Measure recovery-read and temporal-projection costs at larger ledger sizes.
3. Keep Issue #138 open until write/read trade-offs, recovery behavior, and data-integrity tests are reviewed.
4. Do not alter SQLite durability or timeout settings without a separately justified design and regression coverage.

---

# Résumé français

Le dernier run CI réussi a validé les 1 500 écritures de cycles pour 1, 2, 4 et 8 workers, sans erreur de verrouillage. La latence médiane est restée proche de 1,8–1,9 ms, tandis que le P95 a atteint 17,19 ms avec quatre workers et 35,86 ms avec huit workers. Une exécution précédente avait rencontré une erreur SQLite « database is locked » à huit workers, mais elle n'a pas été reproduite lors du run instrumenté suivant.

Le nouvel index à trois clés entraîne un coût mesurable : +17,2 % sur la médiane des insertions, +11,9 % sur celle des mises à jour, une taille d'index multipliée par 2,60 et une taille de base de données supérieure de 16,4 % avant mutation. Ce coût doit être comparé à la réduction de 14,8 % à 17,2 % de la latence médiane de lecture observée précédemment.

Les tests utilisent SQLite local, des données synthétiques, le mode DELETE et synchronous=FULL. Ils ne constituent pas une garantie de performance en production. Aucun changement de durabilité ni aucune nouvelle stratégie de retry n'a été introduit.

# English summary

The latest successful CI run committed all 1,500 expected monitoring cycles across 1, 2, 4, and 8 workers with zero lock failures. Median commit latency stayed around 1.8–1.9 ms, while P95 reached 17.19 ms at four workers and 35.86 ms at eight workers. An earlier run encountered one SQLite "database is locked" error at eight workers; the subsequent instrumented run did not reproduce it.

The new three-key alert index has a measurable cost: +17.2% median insert latency, +11.9% median update latency, 2.60× index bytes, and +16.4% database size before mutation. This must be weighed against the previously measured 14.8%–17.2% reduction in median read latency.

The tests use synthetic local SQLite workloads, DELETE journal mode, and synchronous=FULL. They are not production performance guarantees. No durability setting or retry policy was changed.
